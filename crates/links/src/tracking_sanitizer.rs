use iced_common::{ApiError, ErrorCode};
use url::Url;

/// ClearURLs-inspired dictionary of known marketing/tracking query parameters.
/// Functional parameters (video IDs, search queries, product IDs, pagination, etc.)
/// are explicitly preserved.
const EXACT_TRACKING_PARAMS: &[&str] = &[
    "fbclid",
    "gclid",
    "dclid",
    "gbraid",
    "wbraid",
    "gclsrc",
    "msclkid",
    "yclid",
    "ymclid",
    "mc_cid",
    "mc_eid",
    "igshid",
    "igsh",
    "_hsenc",
    "_hsmi",
    "hsctatracking",
    "mkt_tok",
    "oly_enc_id",
    "oly_anon_id",
    "vero_id",
    "vero_conv",
    "wickedid",
    "twclid",
    "ttclid",
    "li_fat_id",
    "s_cid",
    "spm",
    "ref_src",
    "ref_url",
    "zanpid",
    "epik",
    "pp",
    "feature",
    "rb_clickid",
    "sclid",
    "irclickid",
    "clickid",
    "sc_cid",
    "pk_campaign",
    "pk_kwd",
    "pk_source",
    "pk_medium",
    "pk_content",
    "mtm_campaign",
    "mtm_source",
    "mtm_medium",
    "mtm_kwd",
    "mtm_content",
    "hsa_acc",
    "hsa_cam",
    "hsa_grp",
    "hsa_ad",
    "hsa_src",
    "hsa_net",
    "hsa_ver",
    "hsa_la",
    "hsa_ol",
    "hsa_kw",
    "hsa_mt",
    "hsa_tgt",
];

const TRACKING_PREFIXES: &[&str] = &["utm_", "icid", "wt_", "ad_", "ga_"];

const SIGNATURE_PARAM_INDICATORS: &[&str] = &[
    "x-amz-signature",
    "x-goog-signature",
    "signature",
    "sig",
    "hmac",
    "x-amz-signedheaders",
    "policy",
    "key-pair-id",
];

#[derive(Debug, Clone)]
pub struct TrackingSanitizeResult {
    pub cleaned_url: Url,
    pub removed_params: Vec<String>,
    pub has_signature_params: bool,
}

fn is_tracking_param(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if EXACT_TRACKING_PARAMS.contains(&lower.as_str()) {
        return true;
    }
    TRACKING_PREFIXES.iter().any(|p| lower.starts_with(p))
}

fn is_signature_param(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SIGNATURE_PARAM_INDICATORS.contains(&lower.as_str())
}

/// Apply iced.cloud tracking parameter policy:
/// - Anonymous users (or registered users with `allow_tracking_params = false`):
///   strip known tracking parameters while preserving functional parameters.
///   If stripping a tracking parameter would invalidate a digitally signed URL,
///   fail explicitly with `TRACKING_POLICY_CONFLICT` instead of silently breaking the link.
/// - Registered users with `allow_tracking_params = true`:
///   preserve URL query parameters and optionally append validated custom attribution parameters.
pub fn sanitize_tracking_parameters(
    url: &Url,
    allow_tracking_params: bool,
    custom_attribution_params: &[(String, String)],
) -> Result<TrackingSanitizeResult, ApiError> {
    let raw_query = match url.query() {
        Some(q) if !q.is_empty() => q,
        _ => {
            if allow_tracking_params && !custom_attribution_params.is_empty() {
                let mut cleaned = url.clone();
                let appended = encode_custom_attribution(custom_attribution_params)?;
                cleaned.set_query(Some(&appended));
                return Ok(TrackingSanitizeResult {
                    cleaned_url: cleaned,
                    removed_params: vec![],
                    has_signature_params: false,
                });
            }
            return Ok(TrackingSanitizeResult {
                cleaned_url: url.clone(),
                removed_params: vec![],
                has_signature_params: false,
            });
        }
    };

    // Inspect decoded keys for tracking & signature indicators while keeping raw segments verbatim
    let raw_segments: Vec<&str> = raw_query.split('&').collect();
    let mut has_signature_params = false;
    let mut kept_raw: Vec<String> = Vec::with_capacity(raw_segments.len());
    let mut removed: Vec<String> = Vec::new();

    for seg in &raw_segments {
        let raw_key = seg.split('=').next().unwrap_or("");
        let decoded_key = url::form_urlencoded::parse(raw_key.as_bytes())
            .next()
            .map(|(k, _)| k.into_owned())
            .unwrap_or_else(|| raw_key.to_string());

        if is_signature_param(&decoded_key) {
            has_signature_params = true;
        }
        if !allow_tracking_params && is_tracking_param(&decoded_key) {
            removed.push(decoded_key);
        } else {
            kept_raw.push((*seg).to_string());
        }
    }

    if !allow_tracking_params && has_signature_params && !removed.is_empty() {
        return Err(ApiError::new(
            ErrorCode::TrackingPolicyConflict,
            "This URL contains both tracking parameters and a cryptographic signature. Stripping tracking parameters would invalidate the signature. Sign in to preserve parameters or provide an unsigned URL without tracking parameters.",
        )
        .with_details(serde_json::json!({ "conflicting_params": removed })));
    }

    let appended_custom = if allow_tracking_params && !custom_attribution_params.is_empty() {
        Some(encode_custom_attribution(custom_attribution_params)?)
    } else {
        None
    };

    // Preserve the exact original URL untouched when no parameters were removed or added!
    if removed.is_empty() && appended_custom.is_none() {
        return Ok(TrackingSanitizeResult {
            cleaned_url: url.clone(),
            removed_params: vec![],
            has_signature_params,
        });
    }

    if let Some(extra) = appended_custom {
        kept_raw.push(extra);
    }

    let mut cleaned = url.clone();
    if kept_raw.is_empty() {
        cleaned.set_query(None);
    } else {
        cleaned.set_query(Some(&kept_raw.join("&")));
    }

    Ok(TrackingSanitizeResult {
        cleaned_url: cleaned,
        removed_params: removed,
        has_signature_params,
    })
}

fn encode_custom_attribution(params: &[(String, String)]) -> Result<String, ApiError> {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in params {
        let clean_k = k.trim();
        let clean_v = v.trim();
        if !clean_k.is_empty()
            && clean_k.len() <= 32
            && clean_v.len() <= 64
            && clean_k
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            && clean_v
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
        {
            ser.append_pair(clean_k, clean_v);
        } else {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "Custom attribution parameters contain invalid characters or exceed length limits.",
            ));
        }
    }
    Ok(ser.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_trackers_and_keeps_functional_params() {
        let u = Url::parse("https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=42&utm_source=twitter&fbclid=IwAR123&gclid=abc").unwrap();
        let res = sanitize_tracking_parameters(&u, false, &[]).unwrap();
        assert_eq!(
            res.cleaned_url.as_str(),
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=42"
        );
        assert_eq!(res.removed_params, vec!["utm_source", "fbclid", "gclid"]);
    }

    #[test]
    fn rejects_signed_url_with_tracking_params_for_anonymous() {
        let u = Url::parse(
            "https://cdn.example.com/doc.pdf?X-Amz-Signature=abcdef&utm_campaign=launch",
        )
        .unwrap();
        let err = sanitize_tracking_parameters(&u, false, &[]).unwrap_err();
        assert_eq!(err.code, ErrorCode::TrackingPolicyConflict);

        // Signed URL WITHOUT tracking params is preserved cleanly!
        let u2 = Url::parse("https://cdn.example.com/doc.pdf?X-Amz-Signature=abcdef&Expires=999&name=hello%20world&flag").unwrap();
        let ok = sanitize_tracking_parameters(&u2, false, &[]).unwrap();
        assert_eq!(ok.cleaned_url.as_str(), u2.as_str());
    }

    #[test]
    fn registered_user_can_keep_and_add_safe_attribution() {
        let u = Url::parse("https://example.com/shop?product=42&utm_source=newsletter").unwrap();
        let res = sanitize_tracking_parameters(
            &u,
            true,
            &[("campaign".to_string(), "winter_2026".to_string())],
        )
        .unwrap();
        assert!(res.cleaned_url.as_str().contains("utm_source=newsletter"));
        assert!(res.cleaned_url.as_str().contains("campaign=winter_2026"));
    }
}
