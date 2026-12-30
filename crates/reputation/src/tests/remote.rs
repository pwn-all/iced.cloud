use super::*;
use ReputationVerdict::{Malicious, Safe, Suspicious};

fn target(host: &str) -> UrlCheckTarget {
    let url = Url::parse(&format!(
        "https://{host}/private-file?token=private-query#private-key"
    ))
    .unwrap();
    UrlCheckTarget::from_url(&url, false)
}

fn providers(base: &str) -> Vec<Box<dyn ReputationProvider>> {
    let key = || SecretString::new("fixture-key");
    vec![
        Box::new(VirusTotalProvider::with_base_url(
            key(),
            base.into(),
            memory_cache(),
            10,
            100,
        )),
        Box::new(GoogleSafeBrowsingProvider::with_base_url(
            key(),
            base.into(),
        )),
        Box::new(UrlHausProvider::with_base_url(key(), base.into())),
        Box::new(GoogleWebRiskProvider::with_base_url(key(), base.into())),
        Box::new(PhishTankProvider::with_base_url(key(), base.into())),
    ]
}

#[tokio::test]
async fn unique_sensitive_subdomains_never_leave_the_server() {
    let (base, hits) = http_server("500 Error", String::new(), Duration::ZERO).await;
    let private = target("abcdefghijklmnopqrstuvwxyz012345.download.example");
    for provider in providers(&base) {
        assert_eq!(
            provider.check(&private).await.unwrap(),
            (Safe, None),
            "{}",
            provider.name()
        );
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn domain_providers_send_only_the_host_or_origin() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/", listener.local_addr().unwrap());
    let file = target("Files.Example.");
    for provider in providers(&base) {
        assert!(provider.safe_for_sensitive_urls());
        let receive = async {
            let (socket, _) = listener.accept().await.unwrap();
            use tokio::io::{AsyncBufReadExt, BufReader};
            let mut reader = BufReader::new(socket);
            let mut headers = String::new();
            while !headers.ends_with("\r\n\r\n") {
                assert_ne!(reader.read_line(&mut headers).await.unwrap(), 0);
            }

            let length = headers
                .to_ascii_lowercase()
                .lines()
                .find_map(|s| s.strip_prefix("content-length: "))
                .unwrap_or("0")
                .parse()
                .unwrap();
            let mut body = vec![0; length];
            reader.read_exact(&mut body).await.unwrap();
            let reply = r#"{"query_status":"no_results"}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            );
            reader
                .get_mut()
                .write_all(response.as_bytes())
                .await
                .unwrap();
            (headers, String::from_utf8(body).unwrap())
        };
        let (result, (headers, body)) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(provider.check(&file), receive)
        })
        .await
        .unwrap();
        assert_eq!(result.unwrap(), (Safe, None));
        assert!(!headers.contains("private-") && !body.contains("private-"));
        match provider.name() {
            "virustotal_domain" => {
                assert!(headers.starts_with("GET /api/v3/domains/files.example HTTP/"));
                assert!(headers
                    .to_ascii_lowercase()
                    .contains("\r\nx-apikey: fixture-key\r\n"));
            }
            "google_safe_browsing" => {
                assert!(headers.starts_with("POST /v4/threatMatches:find?key=fixture-key HTTP/"));
                let json: serde_json::Value = serde_json::from_str(&body).unwrap();
                assert_eq!(
                    json["threatInfo"]["threatEntries"],
                    serde_json::json!([{"url":"https://files.example/"},{"url":"http://files.example/"}])
                );
            }
            "urlhaus_host" => {
                assert!(headers.starts_with("POST /v1/host/ HTTP/"));
                assert!(headers
                    .to_ascii_lowercase()
                    .contains("\r\nauth-key: fixture-key\r\n"));
                assert_eq!(body, "host=files.example");
            }
            "google_webrisk" => {
                assert!(headers.starts_with("GET /v1/uris:search?"));
                let params = headers
                    .split_once('?')
                    .unwrap()
                    .1
                    .split_whitespace()
                    .next()
                    .unwrap();
                let pairs: Vec<_> = url::form_urlencoded::parse(params.as_bytes()).collect();
                assert!(pairs.contains(&("uri".into(), "https://files.example/".into())));
                assert!(pairs.contains(&("key".into(), "fixture-key".into())));
                let mut types: Vec<_> = pairs
                    .iter()
                    .filter(|(key, _)| key == "threatTypes")
                    .map(|(_, value)| value.as_ref())
                    .collect();
                types.sort_unstable();
                assert_eq!(
                    types,
                    ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"]
                );
            }
            "phishtank" => {
                assert!(headers.starts_with("POST /checkurl/ HTTP/"));
                assert_eq!(
                    body,
                    "url=https%3A%2F%2Ffiles.example%2F&format=json&app_key=fixture-key"
                );
            }
            name => panic!("unexpected provider {name}"),
        }
    }
}

#[tokio::test]
async fn provider_errors_distinguish_quota_from_invalid_or_unavailable_service() {
    for (status, reason) in [
        ("200 OK", "invalid JSON"),
        ("503 Unavailable", "503"),
        ("429 Too Many Requests", "429"),
    ] {
        let (base, _) = http_server(status, "html".into(), Duration::ZERO).await;
        for provider in providers(&base) {
            let error = provider.check(&target("files.example")).await.unwrap_err();
            if reason == "429"
                && matches!(
                    provider.name(),
                    "phishtank" | "virustotal_domain" | "google_safe_browsing"
                )
            {
                assert!(matches!(error, ReputationError::RateLimited(_)), "{error}");
            } else {
                assert!(
                    matches!(&error,ReputationError::ProviderUnavailable(message) if message.contains(reason)),
                    "{error}"
                );
            }
            assert!(!error.to_string().contains("fixture-key"));
        }
    }
    let (base, _) = http_server(
        "509 Bandwidth Limit Exceeded",
        String::new(),
        Duration::ZERO,
    )
    .await;
    let provider = PhishTankProvider::with_base_url(SecretString::new("key"), base);
    assert!(matches!(
        provider.check(&target("files.example")).await,
        Err(ReputationError::RateLimited(_))
    ));
}

#[tokio::test]
async fn phishtank_requires_current_verified_database_entries() {
    for (listed, verified, valid, verdict) in [
        (true, true, true, Malicious),
        (false, true, true, Safe),
        (true, false, true, Safe),
        (true, true, false, Safe),
    ] {
        let body =
            serde_json::json!({"results":{"in_database":listed,"verified":verified,"valid":valid}});
        let (base, _) = http_server("200 OK", body.to_string(), Duration::ZERO).await;
        let provider = PhishTankProvider::with_base_url(SecretString::new("key"), base);
        assert_eq!(
            provider.check(&target("bank.example")).await.unwrap().0,
            verdict
        );
    }
}

#[tokio::test]
async fn urlhaus_does_not_condemn_an_entire_shared_host() {
    for (body, expected) in [
        (r#"{"query_status":"ok","url_count":"1"}"#, Malicious),
        (r#"{"query_status":"ok","url_count":"0"}"#, Safe),
        (r#"{"query_status":"ok"}"#, Malicious),
    ] {
        let (base, _) = http_server("200 OK", body.into(), Duration::ZERO).await;
        let provider = UrlHausProvider::with_base_url(SecretString::new("key"), base);
        assert_eq!(
            provider.check(&target("files.example")).await.unwrap().0,
            expected
        );
        assert_eq!(
            provider.check(&target("github.com")).await.unwrap(),
            (Safe, None)
        );
    }
}

#[tokio::test]
async fn google_threat_reasons_identify_the_matching_categories() {
    let body = serde_json::json!({
        "matches":[
            {"threatType":"SOCIAL_ENGINEERING"},
            {"threatType":"MALWARE"},
            {"threatType":"MALWARE"},
            {}
        ],
        "threat":{"threatTypes":["MALWARE","SOCIAL_ENGINEERING"]}
    });
    let (base, _) = http_server("200 OK", body.to_string(), Duration::ZERO).await;
    let gsb = GoogleSafeBrowsingProvider::with_base_url(SecretString::new("key"), base.clone());
    let risk = GoogleWebRiskProvider::with_base_url(SecretString::new("key"), base);
    for provider in [&gsb as &dyn ReputationProvider, &risk] {
        let (verdict, reason) = provider.check(&target("bank.example")).await.unwrap();
        assert_eq!(verdict, Malicious);
        assert!(reason.unwrap().ends_with("(MALWARE, SOCIAL_ENGINEERING)"));
    }
}

#[tokio::test]
async fn vt_preserves_counts_and_distinguishes_weak_and_strong_signals() {
    for (malicious, suspicious, expected) in [
        (0, 1, Safe),
        (0, 2, Suspicious),
        (1, 0, Suspicious),
        (2, 0, Suspicious),
        (3, 0, Malicious),
    ] {
        let body = serde_json::json!({"data":{"attributes":{
            "creation_date":-1,
            "last_analysis_stats":{"malicious":malicious,"suspicious":suspicious}
        }}});
        let (base, _) = http_server("200 OK", body.to_string(), Duration::ZERO).await;
        let vt = VirusTotalProvider::with_base_url(
            SecretString::new("key"),
            base,
            memory_cache(),
            10,
            500,
        );
        let report = vt.check_domain_detailed("files.example").await.unwrap();
        assert_eq!(report.verdict, expected);
        assert_eq!(report.malicious, Some(malicious));
        assert_eq!(report.suspicious, Some(suspicious));
        assert_eq!(report.creation_date, None);
        assert_eq!(report.reason.is_some(), expected != Safe);
    }
}

#[tokio::test]
async fn vt_daily_budget_is_shared_across_clients_and_counts_unknown_domains() {
    let (base, hits) = http_server("404 Not Found", String::new(), Duration::ZERO).await;
    let cache = memory_cache();
    let client = || {
        VirusTotalProvider::with_base_url(
            SecretString::new("key"),
            base.clone(),
            cache.clone(),
            10,
            1,
        )
    };
    let day = Utc::now().date_naive();
    let unknown = client()
        .check_domain_detailed("unknown.example")
        .await
        .unwrap();
    assert_eq!(unknown.verdict, Safe);
    assert_eq!((unknown.malicious, unknown.suspicious), (None, None));
    let mut next = client().check_domain_detailed("another.example").await;
    // The provider uses UTC calendar days, even with an in-memory quota store.
    let crossed_midnight = next.is_ok() && Utc::now().date_naive() != day;
    if crossed_midnight {
        next = client().check_domain_detailed("third.example").await;
    }
    assert!(matches!(next,Err(ReputationError::RateLimited(reason)) if reason.contains("daily")));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        if crossed_midnight { 2 } else { 1 }
    );
}

#[tokio::test]
async fn rdap_distinguishes_absent_dates_from_retryable_errors() {
    let (base, hits) = http_server("429 Too Many Requests", String::new(), Duration::ZERO).await;
    let client = RdapClient::new(base);
    for domain in ["localhost", " Example.DE. ", "example.xn--p1ai"] {
        assert_eq!(client.lookup_registration_date(domain).await.unwrap(), None);
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert!(matches!(
        client.lookup_registration_date("files.example").await,
        Err(ReputationError::RateLimited(_))
    ));
    let (base, _) = http_server("404 Not Found", String::new(), Duration::ZERO).await;
    assert_eq!(
        RdapClient::new(base)
            .lookup_registration_date("files.example")
            .await
            .unwrap(),
        None
    );
    let (base, _) = http_server("503 Unavailable", String::new(), Duration::ZERO).await;
    assert!(
        matches!(RdapClient::new(base).lookup_registration_date("files.example").await,Err(ReputationError::ProviderUnavailable(message)) if message.contains("503"))
    );
}
