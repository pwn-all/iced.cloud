use crate::url_validator::{
    has_dangerous_file_extension, resolve_public_socket_addrs, validate_destination_url,
};
use iced_common::{ApiError, ErrorCode};
use reqwest::header::{CONTENT_DISPOSITION, CONTENT_TYPE, LOCATION};
use std::collections::HashSet;
use std::time::{Duration, Instant};
use url::Url;

const DANGEROUS_CONTENT_TYPES: &[&str] = &[
    "application/x-msdownload",
    "application/x-dosexec",
    "application/x-msdos-program",
    "application/x-msi",
    "application/vnd.microsoft.portable-executable",
    "application/vnd.android.package-archive",
    "application/x-sh",
    "application/x-csh",
    "application/x-shellscript",
    "application/x-executable",
    "application/x-apple-diskimage",
    "application/x-iso9660-image",
    "application/hta",
    "application/java-archive",
];

#[derive(Debug, Clone)]
pub struct RedirectInspectResult {
    pub final_url: Url,
    pub hop_count: usize,
    pub crossed_host: bool,
}

/// Safely inspect a non-sensitive URL's HTTP redirect chain during `create_link`.
///
/// Security guarantees:
/// - Never runs on sensitive URLs (caller must check `has_sensitive_query_or_path` first).
/// - Uses manual redirect loop with `reqwest::redirect::Policy::none()`, `no_proxy()`, `referer(false)`.
/// - Re-runs `validate_destination_url` and `resolve_public_socket_addrs` on EVERY hop.
/// - Pins the validated public `SocketAddr` via `ClientBuilder::resolve` to defeat DNS rebinding.
/// - Sends `HEAD` (falls back to `GET` with `Range: bytes=0-0` on 405/501) and never downloads body bytes.
/// - Detects redirect loops, redirects to private IPs / dangerous schemes / nested shorteners,
///   and executable `Content-Type` / `Content-Disposition` downloads.
pub async fn inspect_redirect_chain(
    initial_url: &Url,
    own_public_host: &str,
    max_hops: usize,
) -> Result<RedirectInspectResult, ApiError> {
    let total_deadline = Instant::now() + Duration::from_secs(5);
    let per_hop_timeout = Duration::from_secs(2);
    let max_hops = max_hops.clamp(1, 10);

    let initial_host = initial_url.host_str().unwrap_or("").to_ascii_lowercase();
    let mut current = initial_url.clone();
    let mut visited = HashSet::new();
    visited.insert(current.as_str().to_string());

    let mut hops = 0usize;

    loop {
        if Instant::now() >= total_deadline {
            // Do not fail legitimate slow origins on probe timeout; return furthest verified URL
            break;
        }

        // Skip active probing if a hop unexpectedly becomes sensitive (e.g., redirected to a signed URL)
        if hops > 0 && iced_reputation::has_sensitive_query_or_path(&current) {
            break;
        }

        let Some(host) = current.host_str().map(|h| h.to_ascii_lowercase()) else {
            return Err(ApiError::new(
                ErrorCode::UnsafeDestination,
                "Redirect target has an invalid host.",
            ));
        };

        // Resolve & validate all DNS records before connecting; pin the validated public SocketAddr!
        let addrs = match resolve_public_socket_addrs(&current).await {
            Ok(a) => a,
            Err(e) => {
                // If an intermediate hop points to a private/loopback IP -> hard reject!
                if hops > 0 {
                    return Err(ApiError::new(
                        ErrorCode::UnsafeDestination,
                        "Destination redirects to a disallowed or unresolvable address.",
                    ));
                }
                return Err(e);
            }
        };
        let pinned_addr = addrs[0];

        let remaining = total_deadline.saturating_duration_since(Instant::now());
        let step_timeout = per_hop_timeout.min(remaining);
        if step_timeout.is_zero() {
            break;
        }

        let Ok(client) = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .referer(false)
            .resolve(&host, pinned_addr)
            .timeout(step_timeout)
            .user_agent("iced-cloud-safety-check/1.0")
            .build()
        else {
            break;
        };

        let resp = match client.head(current.clone()).send().await {
            Ok(r) if r.status().as_u16() == 405 || r.status().as_u16() == 501 => {
                match client
                    .get(current.clone())
                    .header("Range", "bytes=0-0")
                    .send()
                    .await
                {
                    Ok(r2) => r2,
                    Err(_) => break,
                }
            }
            Ok(r) => r,
            Err(_) => {
                // Target may block bots/HEAD or be temporarily slow; keep current verified URL
                break;
            }
        };

        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let Some(loc_val) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()) else {
                break;
            };
            let next_url = current.join(loc_val.trim()).map_err(|_| {
                ApiError::new(
                    ErrorCode::UnsafeDestination,
                    "Destination returned a malformed redirect Location header.",
                )
            })?;

            // Re-validate every redirect target through Layer 0 (blocks javascript:, data:, private IPs, .exe, etc.)
            validate_destination_url(next_url.as_str(), own_public_host).map_err(|_| {
                ApiError::new(
                    ErrorCode::UnsafeDestination,
                    "Destination redirects to an unsafe or disallowed URL.",
                )
            })?;

            if !visited.insert(next_url.as_str().to_string()) {
                return Err(ApiError::new(
                    ErrorCode::UnsafeDestination,
                    "Destination URL contains a redirect loop.",
                ));
            }

            hops += 1;
            current = next_url;
            if hops >= max_hops {
                return Err(ApiError::new(
                    ErrorCode::UnsafeDestination,
                    "Destination URL exceeds the maximum allowed redirect chain depth.",
                ));
            }
            continue;
        }

        // Inspect final response headers for disguised executable downloads
        check_response_headers_for_malware(resp.headers())?;
        break;
    }

    let final_host = current.host_str().unwrap_or("").to_ascii_lowercase();
    Ok(RedirectInspectResult {
        final_url: current,
        hop_count: hops,
        crossed_host: !final_host.is_empty() && final_host != initial_host,
    })
}

pub fn check_response_headers_for_malware(
    headers: &reqwest::header::HeaderMap,
) -> Result<(), ApiError> {
    if let Some(ct) = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) {
        let mime = ct
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if DANGEROUS_CONTENT_TYPES.contains(&mime.as_str()) {
            return Err(ApiError::new(
                ErrorCode::UnsafeDestination,
                "Destination serves an executable, installer, or disk image payload.",
            ));
        }
    }

    if let Some(cd) = headers
        .get(CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(filename) = extract_content_disposition_filename(cd) {
            if has_dangerous_file_extension(&format!("/{filename}")) {
                return Err(ApiError::new(
                    ErrorCode::UnsafeDestination,
                    "Destination serves a dangerous executable or installer attachment.",
                ));
            }
        }
    }

    Ok(())
}

fn extract_content_disposition_filename(cd: &str) -> Option<String> {
    for part in cd.split(';') {
        let trimmed = part.trim();
        let lower = trimmed.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("filename*=") {
            // RFC 5987 format: UTF-8''filename.exe
            let raw = rest.rsplit("''").next().unwrap_or(rest).trim_matches('"');
            return Some(raw.to_string());
        }
        if lower.starts_with("filename=") {
            let raw = trimmed[9..].trim().trim_matches('"');
            return Some(raw.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderValue};

    #[test]
    fn blocks_executable_content_type_and_disposition() {
        let mut h1 = HeaderMap::new();
        h1.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/vnd.android.package-archive"),
        );
        assert!(check_response_headers_for_malware(&h1).is_err());

        let mut h2 = HeaderMap::new();
        h2.insert(
            CONTENT_DISPOSITION,
            HeaderValue::from_static(r#"attachment; filename="invoice.pdf.exe""#),
        );
        assert!(check_response_headers_for_malware(&h2).is_err());

        let mut h3 = HeaderMap::new();
        h3.insert(
            CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename*=UTF-8''setup%2Emsi"),
        );
        assert!(check_response_headers_for_malware(&h3).is_err());

        let mut ok = HeaderMap::new();
        ok.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        ok.insert(
            CONTENT_DISPOSITION,
            HeaderValue::from_static(r#"inline; filename="report.pdf""#),
        );
        assert!(check_response_headers_for_malware(&ok).is_ok());
    }
}
