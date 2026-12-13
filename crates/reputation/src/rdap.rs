use chrono::{DateTime, Utc};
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
/// Returns `None` gracefully for registries without RDAP support (e.g. `.ru`, `.рф`, `.su`, `.de`)
/// or on network timeout, so unknown registration dates never cause false-positive blocks.
pub struct RdapClient {
    client: reqwest::Client,
    base_url: String,
}

impl Default for RdapClient {
    fn default() -> Self {
        Self::new("https://rdap.org".to_string())
    }
}

impl RdapClient {
    pub fn new(base_url: String) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(1800))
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
    ) -> Option<DateTime<Utc>> {
        let domain = registrable_domain
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if domain.is_empty() || !domain.contains('.') {
            return None;
        }
        // Skip TLDs known to lack public IANA RDAP registration dates to avoid wasted latency
        if let Some(tld) = domain.rsplit('.').next() {
            if matches!(
                tld,
                "ru" | "su" | "xn--p1ai" | "de" | "jp" | "it" | "ch" | "be"
            ) {
                return None;
            }
        }

        let url = format!("{}/domain/{domain}", self.base_url);
        let resp = self
            .client
            .get(&url)
            .header("accept", "application/rdap+json, application/json")
            .send()
            .await
            .ok()?;

        if !resp.status().is_success() {
            return None;
        }

        let body: RdapResponse = resp.json().await.ok()?;
        parse_registration_event(&body.events)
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
