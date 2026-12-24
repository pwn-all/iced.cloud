use crate::ReputationError;
use chrono::{DateTime, Utc};
use reqwest::StatusCode;
use serde::Deserialize;
use std::time::Duration;

#[derive(Deserialize)]
struct RdapResponse {
    #[serde(default)]
    events: Vec<RdapEvent>,
}

#[derive(Deserialize)]
struct RdapEvent {
    #[serde(rename = "eventAction", default)]
    event_action: String,
    #[serde(rename = "eventDate", default)]
    event_date: String,
}

/// Lightweight RDAP domain registration date lookup (fallback when VirusTotal lacks `creation_date`).
/// `Ok(None)` means that the registry gives no date (e.g. `.ru`, `.рф`, `.su`, `.de`), so asking
/// again soon is pointless. `Err` means that the lookup itself failed.
pub struct RdapClient {
    client: reqwest::Client,
    base_url: String,
}

pub(crate) const RDAP_TIMEOUT: Duration = Duration::from_millis(1800);

impl Default for RdapClient {
    fn default() -> Self {
        Self::new("https://rdap.org".to_string())
    }
}

impl RdapClient {
    pub fn new(base_url: String) -> Self {
        let client = reqwest::Client::builder()
            .timeout(RDAP_TIMEOUT)
            .redirect(reqwest::redirect::Policy::limited(3))
            .user_agent("iced-cloud-rdap/1.0")
            .build()
            .expect("reqwest client");
        Self {
            client,
            base_url: base_url.trim_end_matches('/').to_string(),
        }
    }

    pub async fn lookup_registration_date(
        &self,
        registrable_domain: &str,
    ) -> Result<Option<DateTime<Utc>>, ReputationError> {
        let domain = registrable_domain
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if domain.is_empty() || !domain.contains('.') {
            return Ok(None);
        }
        // Skip TLDs known to lack public IANA RDAP registration dates to avoid wasted latency
        if let Some(tld) = domain.rsplit('.').next() {
            if matches!(
                tld,
                "ru" | "su" | "xn--p1ai" | "de" | "jp" | "it" | "ch" | "be"
            ) {
                return Ok(None);
            }
        }

        let url = format!("{}/domain/{domain}", self.base_url);
        let resp = self
            .client
            .get(&url)
            .header("accept", "application/rdap+json, application/json")
            .send()
            .await
            .map_err(|e| ReputationError::ProviderUnavailable(format!("RDAP: {e}")))?;

        match resp.status() {
            s if s.is_success() => {}
            StatusCode::TOO_MANY_REQUESTS => {
                return Err(ReputationError::RateLimited("RDAP".into()))
            }
            // 404: no RDAP server for this ending, or no such domain
            s if s.is_client_error() => return Ok(None),
            s => return Err(ReputationError::ProviderUnavailable(format!("RDAP: {s}"))),
        }

        let body: RdapResponse = resp
            .json()
            .await
            .map_err(|e| ReputationError::ProviderUnavailable(format!("RDAP: {e}")))?;
        Ok(parse_registration_event(&body.events))
    }
}

fn parse_registration_event(events: &[RdapEvent]) -> Option<DateTime<Utc>> {
    for ev in events {
        if ev.event_action.eq_ignore_ascii_case("registration") {
            if let Ok(dt) = DateTime::parse_from_rfc3339(ev.event_date.trim()) {
                return Some(dt.with_timezone(&Utc));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rdap_registration_event() {
        let events = vec![
            RdapEvent {
                event_action: "last changed".into(),
                event_date: "2026-12-10T00:00:00Z".into(),
            },
            RdapEvent {
                event_action: "registration".into(),
                event_date: "2026-12-01T12:00:00Z".into(),
            },
        ];
        let dt = parse_registration_event(&events).unwrap();
        assert_eq!(dt.to_rfc3339(), "2026-12-01T12:00:00+00:00");
    }
}
