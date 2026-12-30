use crate::url_validator::{
    file_name_ends_with, has_dangerous_file_extension, resolve_public_socket_addrs,
    validate_destination_url,
};
use iced_common::{ApiError, ErrorCode};
use reqwest::header::{CONTENT_DISPOSITION, CONTENT_TYPE, LOCATION};
use std::future::Future;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::time::timeout_at;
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

/// Dangerous as a download, but common at the end of ordinary page addresses (`/vercel/next.js`).
const ATTACHMENT_ONLY_EXTENSIONS: &[&str] = &[".com", ".js"];

#[derive(Debug, Clone)]
pub struct RedirectInspectResult {
    /// Where a visitor may end up: the last URL, or every URL of a loop. A loop usually waits for a
    /// cookie, which a browser keeps and this probe does not.
    pub destinations: Vec<Url>,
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
/// - Detects redirects to private IPs / dangerous schemes / nested shorteners,
///   and executable `Content-Type` / `Content-Disposition` downloads.
pub async fn inspect_redirect_chain(
    initial_url: &Url,
    own_public_host: &str,
    max_hops: usize,
) -> Result<RedirectInspectResult, ApiError> {
    let total = Duration::from_secs(5);
    follow_redirects(
        initial_url,
        own_public_host,
        max_hops,
        total,
        |url| async move { resolve_public_socket_addrs(&url).await },
    )
    .await
}

/// `resolve` must only return addresses that are safe to connect to.
async fn follow_redirects<F, R>(
    initial_url: &Url,
    own_public_host: &str,
    max_hops: usize,
    total: Duration,
    resolve: F,
) -> Result<RedirectInspectResult, ApiError>
where
    F: Fn(Url) -> R,
    R: Future<Output = Result<Vec<SocketAddr>, ApiError>>,
{
    let total_deadline = Instant::now() + total;
    let per_hop_timeout = Duration::from_secs(2);
    let max_hops = max_hops.clamp(1, 10);

    let initial_host = initial_url.host_str().unwrap_or("").to_ascii_lowercase();
    let mut current = initial_url.clone();
    let mut visited = vec![current.clone()];
    let mut loop_start = None;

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
        let looked_up = timeout_at(total_deadline.into(), resolve(current.clone())).await;
        let addrs = match looked_up {
            Err(_) => break,
            Ok(Ok(a)) => a,
            Ok(Err(e)) => {
                // If an intermediate hop points to a private/loopback IP -> hard reject!
                if hops > 0 && e.code == ErrorCode::InvalidUrl {
                    return Err(ApiError::new(
                        ErrorCode::UnsafeDestination,
                        "Destination redirects to a disallowed or unresolvable address.",
                    ));
                }
                return Err(e);
            }
        };
        let pinned_addr = addrs[0];

        let Ok(client) = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .referer(false)
            .resolve(&host, pinned_addr)
            .user_agent("iced-cloud-safety-check/1.0")
            .build()
        else {
            break;
        };

        // One deadline for HEAD and the fallback GET together
        let hop_deadline = total_deadline.min(Instant::now() + per_hop_timeout);
        let probe = timeout_at(hop_deadline.into(), async {
            let resp = client.head(current.clone()).send().await?;
            if !matches!(resp.status().as_u16(), 405 | 501) {
                return Ok(resp);
            }
            client
                .get(current.clone())
                .header("Range", "bytes=0-0")
                .send()
                .await
        });
        let Ok(Ok(resp)) = probe.await else {
            // Target may block bots/HEAD or be temporarily slow; keep current verified URL
            break;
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

            loop_start = visited.iter().position(|url| *url == next_url);
            if loop_start.is_some() {
                break;
            }

            hops += 1;
            current = next_url;
            visited.push(current.clone());
            if hops > max_hops {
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

    let destinations = visited.split_off(loop_start.unwrap_or(visited.len() - 1));
    let crossed_host = destinations
        .iter()
        .filter_map(|url| url.host_str())
        .any(|host| !host.eq_ignore_ascii_case(&initial_host));
    Ok(RedirectInspectResult {
        destinations,
        hop_count: hops,
        crossed_host,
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
            if has_dangerous_file_extension(&filename)
                || file_name_ends_with(&filename, ATTACHMENT_ONLY_EXTENSIONS)
            {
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

    /// Answers `/r/N` with a redirect to `/r/N-1`, and `/slow` after a second (405 for HEAD).
    /// `/start`, `/page` and `/check` need a cookie that the probe does not send.
    async fn redirect_server() -> SocketAddr {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut reader = BufReader::new(&mut socket);
                    let mut request = String::new();
                    while !request.ends_with("\r\n\r\n") {
                        if !matches!(reader.read_line(&mut request).await, Ok(n) if n > 0) {
                            return;
                        }
                    }
                    let path = request.split(' ').nth(1).unwrap_or("/");
                    let head = match path.strip_prefix("/r/").and_then(|n| n.parse::<u32>().ok()) {
                        Some(n) if n > 0 => format!("302 Found\r\nLocation: /r/{}", n - 1),
                        Some(_) => "200 OK".into(),
                        None if path == "/private" => {
                            "307 Temporary Redirect\r\nLocation: https://files.example/get?token=hidden".into()
                        }
                        None if path == "/malformed" => "302 Found\r\nLocation: http://[".into(),
                        None if path == "/unsafe" => "302 Found\r\nLocation: file:///tmp/a".into(),
                        None if path == "/missing" => "302 Found".into(),
                        None if path == "/fallback" && request.starts_with("HEAD") => "501 Not Implemented".into(),
                        None if path == "/fallback" && request.starts_with("GET")
                            && request.to_ascii_lowercase().contains("\r\nrange: bytes=0-0\r\n") =>
                        {
                            "206 Partial Content\r\nContent-Type: application/x-msdownload".into()
                        }
                        None if path == "/self" => "302 Found\r\nLocation: /self".into(),
                        None if path == "/start" => "302 Found\r\nLocation: /page".into(),
                        None if path == "/page" => "302 Found\r\nLocation: /check".into(),
                        None if path == "/check" => "302 Found\r\nLocation: /page".into(),
                        None => {
                            tokio::time::sleep(Duration::from_millis(1200)).await;
                            if request.starts_with("HEAD") {
                                "405 Method Not Allowed".into()
                            } else {
                                "302 Found\r\nLocation: /r/0".into()
                            }
                        }
                    };
                    let _ = socket
                        .write_all(
                            format!(
                                "HTTP/1.1 {head}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            )
                            .as_bytes(),
                        )
                        .await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn follows_as_many_redirects_as_allowed_and_keeps_the_deadlines() {
        let addr = redirect_server().await;
        let follow = |path: &str, max_hops, total, dns: Duration| {
            let url = Url::parse(&format!("http://hop.example{path}")).unwrap();
            async move {
                let started = Instant::now();
                let res = follow_redirects(&url, "iced.cloud", max_hops, total, |_| async move {
                    tokio::time::sleep(dns).await;
                    Ok(vec![addr])
                })
                .await;
                (res, started.elapsed())
            }
        };
        let five = Duration::from_secs(5);
        assert_eq!(
            follow("/r/1", 1, five, Duration::ZERO)
                .await
                .0
                .unwrap()
                .hop_count,
            1
        );
        assert!(follow("/r/2", 1, five, Duration::ZERO).await.0.is_err());
        assert_eq!(
            follow("/r/5", 5, five, Duration::ZERO)
                .await
                .0
                .unwrap()
                .hop_count,
            5
        );

        // HEAD and the fallback GET share the two seconds of one hop
        let (res, took) = follow("/slow", 5, five, Duration::ZERO).await;
        assert_eq!(res.unwrap().hop_count, 0);
        assert!(took < Duration::from_millis(2300), "{took:?}");

        // DNS counts towards the total
        let half = Duration::from_millis(500);
        let (_, took) = follow("/r/5", 5, half, Duration::from_millis(400)).await;
        assert!(took < Duration::from_millis(700), "{took:?}");
    }

    #[tokio::test]
    async fn a_dns_outage_behind_a_redirect_does_not_blame_the_destination() {
        let addr = redirect_server().await;
        for (answer, expected) in [
            (ErrorCode::InvalidUrl, ErrorCode::UnsafeDestination),
            (
                ErrorCode::ReputationCheckUnavailable,
                ErrorCode::ReputationCheckUnavailable,
            ),
        ] {
            let url = Url::parse("http://hop.example/r/1").unwrap();
            let total = Duration::from_secs(5);
            let res = follow_redirects(&url, "iced.cloud", 5, total, |url| async move {
                match url.path() {
                    "/r/1" => Ok(vec![addr]),
                    _ => Err(ApiError::new(answer, "")),
                }
            })
            .await;
            assert_eq!(res.unwrap_err().code, expected);
        }
    }

    /// A browser keeps the cookie and stops at one of these pages, so all of them need a check.
    #[tokio::test]
    async fn a_loop_ends_the_probe_with_every_page_of_the_loop() {
        let addr = redirect_server().await;
        for (path, pages) in [
            ("/self", vec!["/self"]),
            ("/page", vec!["/page", "/check"]),
            ("/start", vec!["/page", "/check"]),
        ] {
            let url = Url::parse(&format!("http://hop.example{path}")).unwrap();
            let total = Duration::from_secs(5);
            let res = follow_redirects(
                &url,
                "iced.cloud",
                5,
                total,
                |_| async move { Ok(vec![addr]) },
            )
            .await
            .unwrap();
            let found: Vec<_> = res.destinations.iter().map(|u| u.path()).collect();
            assert_eq!(found, pages, "{path}");
        }
    }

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

        for name in ["update.js", "SETUP.COM", "update%2Ejs"] {
            let mut h = HeaderMap::new();
            let value = format!("attachment; filename={name}");
            h.insert(CONTENT_DISPOSITION, value.parse().unwrap());
            assert!(check_response_headers_for_malware(&h).is_err(), "{name}");
        }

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

    #[tokio::test]
    async fn redirects_revalidate_locations_and_stop_before_probing_sensitive_targets() {
        let addr = redirect_server().await;
        for path in ["/private", "/malformed", "/unsafe", "/missing", "/fallback"] {
            let url = Url::parse(&format!("http://hop.example{path}")).unwrap();
            let result =
                follow_redirects(&url, "iced.cloud", 3, Duration::from_secs(3), |requested| {
                    assert_eq!(requested, url, "no second lookup for {path}");
                    async move { Ok(vec![addr]) }
                })
                .await;
            match path {
                "/private" => {
                    let result = result.unwrap();
                    assert!(result.crossed_host);
                    assert_eq!(result.hop_count, 1);
                    assert_eq!(
                        result.destinations[0].as_str(),
                        "https://files.example/get?token=hidden"
                    );
                }
                "/missing" => assert_eq!(result.unwrap().destinations, [url]),
                _ => assert_eq!(
                    result.unwrap_err().code,
                    ErrorCode::UnsafeDestination,
                    "{path}"
                ),
            }
        }
        let invalid = Url::parse("file:///tmp/no-host").unwrap();
        assert_eq!(
            inspect_redirect_chain(&invalid, "iced.cloud", 1)
                .await
                .unwrap_err()
                .code,
            ErrorCode::UnsafeDestination
        );
    }
}
