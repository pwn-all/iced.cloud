use super::*;
use iced_security::pow::solve_pow;
use iced_storage::{AdminRepository, LinkRepository, PgAdminRepository, PgLinkRepository};

async fn report(client: &Client, id: &str, category: &str, details: &str) -> Value {
    let request = json!({"resource_id":id,"client_session":"reporter-123"});
    let challenge = client.post("abuse/challenge", request, 200).await.body;
    assert_eq!(challenge["required"], true);
    let solution = solve_pow(&serde_json::from_value(challenge["challenge"].clone()).unwrap());
    let request = json!({"resource_id":id,"client_session":"reporter-123","category":category,"details":details,"pow":solution});
    let receipt = client.post("abuse/report", request.clone(), 202).await.body;
    assert_eq!(receipt["status"], "received");
    assert!(Uuid::parse_str(receipt["reference"].as_str().unwrap()).is_ok());
    assert_eq!(receipt.as_object().unwrap().len(), 2);
    request
}

#[tokio::test]
async fn duplicate_and_closed_room_reports_get_receipts_but_only_live_reports_are_saved() {
    let Some((_serial, pool, valkey)) = connect_real_stack().await else {
        return;
    };
    let state = assemble_state(pool.clone(), valkey);
    let client = Client::new(state.clone());
    let other = Client::new(state);
    let repo = PgAdminRepository::new(pool);
    let room = client
        .post(
            "rooms",
            json!({"connection_mode":"local_network_only"}),
            201,
        )
        .await
        .body;
    let id = room["room_id"].as_str().unwrap();
    let request = report(&client, id, "spam", "first").await;
    assert_eq!(
        client.post("abuse/report", request, 400).await.body["error"]["code"],
        "POW_INVALID"
    );
    report(&client, id, "other", "duplicate").await;
    client
        .post(
            "rooms/close",
            json!({"room_id":id,"host_token":room["host_token"]}),
            200,
        )
        .await;
    report(&other, id, "spam", "closed").await;
    let rows = repo.list_resource_reports("room", id, 10, 0).await.unwrap();
    assert_eq!(rows.total, 1);
    assert_eq!(rows.reports[0].details, "first");
    assert_eq!(rows.reports[0].category, "spam");
}

async fn setup(client: &Client) -> (String, Client) {
    let password = "Strong#IceCloud2026";
    assert_eq!(
        client.get("admin/setup/status", 200).await["initialized"],
        false
    );
    client
        .post(
            "admin/setup",
            json!({"password":password,"password_confirm":"wrong"}),
            400,
        )
        .await;
    let reply = client
        .post(
            "admin/setup",
            json!({"password":password,"password_confirm":password}),
            201,
        )
        .await;
    let base = format!("admin/{}", reply.body["url_hash"].as_str().unwrap());
    client.get("admin/setup/status", 404).await;
    let login = format!("{base}/login");
    client
        .post(&login, json!({"password":"x".repeat(129)}), 401)
        .await;
    client
        .post(&login, json!({"password":"a wrong password"}), 401)
        .await;
    let reply = client.post(&login, json!({"password":password}), 200).await;
    assert_eq!(reply.body["expires_in_secs"], 1800);
    let admin = client.signed_in(&reply, "iced_panel_session", "Path=/api/v1/admin");
    assert_eq!(
        admin.get(&format!("{base}/me"), 200).await["csrf_token"],
        admin.csrf
    );
    (base, admin)
}

#[tokio::test]
async fn moderation_preserves_resolved_reports_and_revokes_the_panel_session_on_logout() {
    let Some((_serial, pool, valkey)) = connect_real_stack().await else {
        return;
    };
    sqlx::query("TRUNCATE admin_panel_config, abuse_reports")
        .execute(&pool)
        .await
        .unwrap();
    let state = assemble_state(pool.clone(), valkey);
    let client = Client::new(state.clone());
    let other = Client::new(state);
    let links = PgLinkRepository::new(pool.clone());
    let repo = PgAdminRepository::new(pool);
    let (base, admin) = setup(&client).await;
    let settings = format!("{base}/settings/pow");
    assert_eq!(
        admin.get(&settings, 200).await["resolve_link_pow_difficulty"],
        8
    );
    let id = super::super::insert_link(&links, chrono::Duration::hours(1)).await;
    report(&client, &id, "phishing", "Fake login").await;
    report(&other, &id, "spam", "Unwanted mail").await;
    let abuse = format!("{base}/abuse");
    let resource = format!("{abuse}/resources/link/{id}");
    let reports = format!("{resource}/reports");
    let moderate = format!("{resource}/moderate");
    let page = admin
        .get(
            &format!("{abuse}?resource_id=%23{id}&resource_type=link&category=phishing&q=LOGIN"),
            200,
        )
        .await;
    assert_eq!(page["total"], 1);
    let group = &page["groups"][0];
    assert_eq!(group["resource_id"], id);
    assert_eq!(group["total_reports"], 2);
    assert_eq!(group["unique_reporters"], 2);
    assert_eq!(group["categories"], json!(["phishing", "spam"]));
    assert_eq!(
        admin
            .get(&format!("{abuse}?category=spam&q=login"), 200)
            .await["total"],
        0
    );
    for filter in [
        "category=fake",
        "resource_type=user",
        "resource_id=0000000",
        &format!("q={}", "a".repeat(65)),
    ] {
        assert_eq!(
            admin.get(&format!("{abuse}?{filter}"), 400).await["error"]["code"],
            "BAD_REQUEST"
        );
    }
    let first = admin.get(&format!("{reports}?limit=1"), 200).await;
    assert_eq!(first["total"], 2);
    assert_eq!(first["reports"].as_array().unwrap().len(), 1);
    let second = admin.get(&format!("{reports}?offset=1"), 200).await;
    let rid = first["reports"][0]["id"].as_str().unwrap();
    assert_eq!(second["reports"].as_array().unwrap().len(), 1);
    let next_id = second["reports"][0]["id"].as_str().unwrap();
    assert_ne!(next_id, rid);
    let all = admin.get(&reports, 200).await;
    assert_eq!(all["reports"][0]["id"], rid);
    assert_eq!(all["reports"][1]["id"], next_id);
    let path = format!("{abuse}/{rid}");
    let note = json!({"status":"dismissed","moderator_notes":"reviewed"});
    let action = json!({"action":"block_link","moderator_notes":"blocked"});
    let logout = format!("{base}/logout");
    let missing_csrf = Client {
        csrf: String::new(),
        ..admin.clone()
    };
    for (verb, path, body) in [
        ("POST", &logout, json!({})),
        ("PATCH", &path, note.clone()),
        ("DELETE", &path, Value::Null),
        ("DELETE", &reports, Value::Null),
        ("POST", &moderate, action.clone()),
    ] {
        assert_eq!(
            missing_csrf.request(verb, path, body, 403).await.body["error"]["code"],
            "FORBIDDEN"
        );
    }
    for path in [&settings, &abuse, &reports] {
        client.get(path, 401).await;
    }
    admin
        .request("PATCH", &path, json!({"status":"bogus"}), 400)
        .await;
    admin
        .request(
            "PATCH",
            &path,
            json!({"status":"reviewing","moderator_notes":"a".repeat(501)}),
            400,
        )
        .await;
    admin
        .post(
            &moderate,
            json!({"action":"dismiss_all","moderator_notes":"a".repeat(501)}),
            400,
        )
        .await;
    let review = admin
        .post(&moderate, json!({"action":"mark_reviewing"}), 200)
        .await;
    assert_eq!(review.body["updated_reports"], 2);
    assert_eq!(review.body["link_status"], "active");
    let dismissed = admin.request("PATCH", &path, note.clone(), 200).await;
    assert_eq!(dismissed.body["status"], "dismissed");
    let blocked = admin.post(&moderate, action.clone(), 200).await;
    assert_eq!(blocked.body["updated_reports"], 1);
    let live = links.get_link(&id).await.unwrap().unwrap();
    assert_eq!(live.status, iced_common::LinkStatus::BlockedMalicious);
    assert_eq!(
        live.reputation_verdict,
        iced_common::ReputationVerdict::Malicious
    );
    let saved = repo
        .get_abuse_report(rid.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(saved.status, "dismissed");
    assert_eq!(saved.moderator_notes, "reviewed");
    let rows = admin.get(&reports, 200).await;
    assert_eq!(rows["reports"][1]["status"], "actioned");
    assert_eq!(rows["reports"][1]["moderator_notes"], "blocked");
    for (op, status) in [("reopen_all", "open"), ("dismiss_all", "dismissed")] {
        let reply = admin.post(&moderate, json!({"action":op}), 200).await;
        assert_eq!(reply.body["updated_reports"], 2);
        let rows = admin.get(&reports, 200).await;
        assert_eq!(rows["reports"][0]["status"], status);
        assert_eq!(rows["reports"][1]["status"], status);
    }
    for op in ["delete_link", "block_link"] {
        let invalid = admin
            .post(
                &format!("{abuse}/resources/room/{id}/moderate"),
                json!({"action":op}),
                400,
            )
            .await;
        assert_eq!(invalid.body["error"]["code"], "POLICY_CONFLICT");
    }
    admin
        .post(&moderate, json!({"action":"delete_link"}), 200)
        .await;
    assert!(links.get_link(&id).await.unwrap().is_none());
    admin.post(&moderate, action, 404).await;
    assert_eq!(
        admin.request("DELETE", &path, Value::Null, 200).await.body["deleted"],
        true
    );
    admin.request("PATCH", &path, note, 404).await;
    admin.request("DELETE", &path, Value::Null, 404).await;
    let bulk = admin.request("DELETE", &reports, Value::Null, 200).await;
    assert_eq!(bulk.body["deleted_count"], 1);
    assert_eq!(admin.get(&reports, 200).await["total"], 0);
    admin.request("DELETE", &reports, Value::Null, 404).await;
    let reply = admin.post(&logout, json!({}), 200).await;
    assert_eq!(reply.body["server_revoked"], true);
    assert!(reply.cookie.unwrap().contains("Max-Age=0"));
    admin.get(&format!("{base}/me"), 401).await;
}

#[tokio::test]
async fn database_outage_never_looks_like_an_empty_queue_or_a_saved_setting() {
    use iced_api::admin::{ModerateResourceRequest, UpdateAbuseReportRequest};
    use iced_common::ErrorCode;
    use iced_storage::{DynamicPowSettings, ModerationAction};
    let Some((_serial, pool, valkey)) = connect_real_stack().await else {
        return;
    };
    let state = assemble_state(pool.clone(), valkey);
    let client = Client::new(state.clone());
    let panel = &state.admin_panel;
    let before = panel.get_pow_settings();
    let id = Uuid::new_v4();
    pool.close().await;

    let status = client.get("admin/setup/status", 500).await;
    assert_eq!(status["error"]["code"], "INTERNAL_ERROR");
    let me = client
        .get(&format!("admin/{}/me", "A".repeat(32)), 503)
        .await;
    assert_eq!(me["error"]["code"], "SERVICE_UNAVAILABLE");
    let updated = panel
        .update_pow_settings(DynamicPowSettings::production_default(17))
        .await
        .unwrap_err();
    assert_eq!(updated.code, ErrorCode::InternalError);
    assert_eq!(panel.get_pow_settings(), before);

    let action = ModerateResourceRequest {
        action: ModerationAction::BlockLink,
        moderator_notes: String::new(),
    };
    let update = UpdateAbuseReportRequest {
        status: "reviewing".into(),
        moderator_notes: String::new(),
    };
    for err in [
        panel
            .list_abuse_groups(serde_json::from_value(json!({})).unwrap())
            .await
            .unwrap_err(),
        panel
            .list_resource_reports(
                "link",
                "AbCd123",
                serde_json::from_value(json!({})).unwrap(),
            )
            .await
            .unwrap_err(),
        panel.update_abuse_report(id, update).await.unwrap_err(),
        panel.delete_abuse_report(id).await.unwrap_err(),
        panel
            .delete_resource_reports("link", "AbCd123")
            .await
            .unwrap_err(),
        panel
            .moderate_resource("link", "AbCd123", action)
            .await
            .unwrap_err(),
    ] {
        assert_eq!(err.code, ErrorCode::InternalError);
        assert!(!err.message.contains("pool"));
    }
}

#[tokio::test]
async fn invalid_moderation_targets_cannot_be_confused_with_missing_reports() {
    use iced_api::admin::ModerateResourceRequest;
    use iced_common::ErrorCode;
    use iced_storage::ModerationAction;
    let Some((_serial, pool, valkey)) = connect_real_stack().await else {
        return;
    };
    let state = assemble_state(pool, valkey);
    let panel = &state.admin_panel;
    for (kind, id) in [("room", "bad"), ("link", "0000000"), ("user", "AbCd123")] {
        let action = ModerateResourceRequest {
            action: ModerationAction::ReopenAll,
            moderator_notes: String::new(),
        };
        for error in [
            panel
                .list_resource_reports(kind, id, serde_json::from_value(json!({})).unwrap())
                .await
                .unwrap_err(),
            panel.delete_resource_reports(kind, id).await.unwrap_err(),
            panel.moderate_resource(kind, id, action).await.unwrap_err(),
        ] {
            assert_eq!(error.code, ErrorCode::BadRequest);
        }
    }
}
