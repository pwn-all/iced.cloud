use super::*;
use iced_storage::{LinkRepository, PgLinkRepository};

#[tokio::test]
async fn rotation_keeps_only_the_rotating_session_and_deletion_wipes_the_link() {
    let Some((_serial, pool, valkey)) = connect_real_stack().await else {
        return;
    };
    let client = Client::new(assemble_state(pool.clone(), valkey));
    let repo = PgLinkRepository::new(pool);
    let link = client
        .post(
            "links",
            json!({"url":"https://example.org/offer","max_opens":5}),
            201,
        )
        .await
        .body;
    let id = link["id"].as_str().unwrap();
    let path = format!("manage/links/{id}");
    let analytics = format!("{path}/analytics?granularity=day");
    client.get(&analytics, 401).await;
    client.request("DELETE", &path, Value::Null, 401).await;
    let login = json!({"id":id,"admin_secret":link["admin_secret"]});
    let sign_in =
        |reply: Reply| client.signed_in(&reply, "iced_mgmt_session", "Path=/api/v1/manage");
    let manager = sign_in(client.post("manage/session", login.clone(), 200).await);
    let previous = sign_in(client.post("manage/session", login.clone(), 200).await);
    assert_eq!(previous.get(&path, 200).await["remaining_opens"], 5);
    let invalid = manager
        .request(
            "PATCH",
            &path,
            json!({"status":"paused","allowed_os":[]}),
            400,
        )
        .await;
    assert_eq!(invalid.body["error"]["code"], "POLICY_CONFLICT");
    assert_eq!(manager.get(&path, 200).await["status"], "active");
    let edit = manager.request("PATCH",&path,json!({"status":"paused","geo_allow_countries":["ca","CA"],"allowed_os":["ios"],"block_tor":true}),200).await;
    assert_eq!(edit.body["geo_allow_countries"], json!(["CA"]));
    let saved = previous.get(&path, 200).await;
    assert_eq!(saved["status"], "paused");
    assert_eq!(saved["max_opens"], 5);
    assert_eq!(saved["allowed_os"], json!(["ios"]));
    assert_eq!(saved["block_tor"], true);
    let updated = manager
        .request(
            "PATCH",
            &path,
            json!({"max_opens":null,"status":"active"}),
            200,
        )
        .await;
    assert_eq!(updated.body.get("max_opens"), Some(&Value::Null));
    let stats = manager.get(&analytics, 200).await;
    assert_eq!(stats["granularity"], "day");
    assert_eq!(stats["total_successful_opens"], 0);
    let rotate = format!("{path}/rotate-key");
    let wrong = Client {
        csrf: previous.csrf.clone(),
        ..manager.clone()
    };
    wrong.post(&rotate, json!({}), 401).await;
    let rotated = manager.post(&rotate, json!({}), 200).await.body;
    let new_secret = rotated["admin_secret"].as_str().unwrap();
    assert_ne!(link["admin_secret"], new_secret);
    assert_eq!(
        rotated["admin_url"],
        format!("https://iced.cloud/l#{id}!{new_secret}")
    );
    previous.get(&path, 401).await;
    assert_eq!(manager.get(&path, 200).await["status"], "active");
    assert_eq!(
        client.post("manage/session", login, 401).await.body["error"]["code"],
        "AUTHENTICATION_FAILED"
    );
    let fresh = sign_in(
        client
            .post(
                "manage/session",
                json!({"id":id,"admin_secret":new_secret}),
                200,
            )
            .await,
    );
    assert_eq!(
        fresh.request("DELETE", &path, Value::Null, 200).await.body["deleted"],
        true
    );
    assert!(repo.get_link(id).await.unwrap().is_none());
    assert_eq!(
        manager.get(&path, 404).await["error"]["code"],
        "LINK_UNAVAILABLE"
    );
}

#[tokio::test]
async fn account_ownership_controls_tracking_policy_link_listing_and_edits() {
    let Some((_serial, pool, valkey)) = connect_real_stack().await else {
        return;
    };
    let client = Client::new(assemble_state(pool, valkey));
    let owner = accounts::register(&client).await;
    let visitor = accounts::register(&client).await;
    let target =
        json!({"url":"https://example.org/doc?utm_source=letter","allow_tracking_params":true});
    let preview = owner.post("links/preview", target.clone(), 200).await.body;
    assert_eq!(preview["cleaned_url"], target["url"]);
    assert_eq!(preview["max_lifetime_days"], 31);
    let link = owner.post("links", target.clone(), 201).await.body;
    let id = link["id"].as_str().unwrap();
    let path = format!("manage/links/{id}");
    assert_eq!(owner.get("accounts/links", 200).await["links"][0]["id"], id);
    assert_eq!(visitor.get("accounts/links", 200).await["links"], json!([]));
    visitor.get(&path, 401).await;
    visitor.request("DELETE", &path, Value::Null, 401).await;
    owner
        .request("PATCH", &path, json!({"max_opens":2}), 200)
        .await;
    assert_eq!(owner.get(&path, 200).await["remaining_opens"], 2);
    owner.request("DELETE", &path, Value::Null, 200).await;
    owner.get(&path, 404).await;
    assert_eq!(owner.get("accounts/links", 200).await["links"], json!([]));
    let logout = owner.post("accounts/logout", json!({}), 200).await;
    assert!(logout.cookie.unwrap().contains("Max-Age=0"));
    owner.get("accounts/links", 401).await;
    let preview = owner.post("links/preview", target, 200).await.body;
    assert_eq!(preview["cleaned_url"], "https://example.org/doc");
    assert_eq!(preview["max_lifetime_days"], 1);
    assert_eq!(
        client.post("accounts/logout", json!({}), 200).await.body["logged_out"],
        true
    );
    client.get("accounts/links", 401).await;
    client.get("accounts/me", 401).await;
    client
        .request("DELETE", "accounts/me", Value::Null, 401)
        .await;
}
