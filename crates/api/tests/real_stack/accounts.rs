use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use iced_storage::{AccountRepository, PgAccountRepository, StorageError};
use ring::{
    digest::{digest, SHA256},
    rand::SystemRandom,
    signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
};
use serde_cbor_2::Value::{Bytes, Integer, Map, Text};

// A test authenticator for localhost. Use real WebAuthn messages so the server
// persists and verifies a credential and advances its signature counter.
struct Passkey {
    key: EcdsaKeyPair,
    id: Uuid,
}

impl Passkey {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
        let der = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        Self {
            key: EcdsaKeyPair::from_pkcs8(alg, der.as_ref(), &rng).unwrap(),
            id: Uuid::new_v4(),
        }
    }

    fn registration(&self, start: &Value) -> Value {
        let point = self.key.public_key().as_ref();
        // COSE EC2 key, ES256, P-256, uncompressed x and y coordinates.
        let cose = Map([
            (Integer(1), Integer(2)),
            (Integer(3), Integer(-7)),
            (Integer(-1), Integer(1)),
            (Integer(-2), Bytes(point[1..33].to_vec())),
            (Integer(-3), Bytes(point[33..].to_vec())),
        ]
        .into());
        let mut auth = digest(&SHA256, b"localhost").as_ref().to_vec();
        auth.push(0x45); // user present, verified, attested credential data
        auth.extend([0; 20]); // counter and AAGUID
        auth.extend(16u16.to_be_bytes());
        auth.extend(self.id.as_bytes());
        auth.extend(serde_cbor_2::to_vec(&cose).unwrap());
        let attestation = Map([
            (Text("fmt".into()), Text("none".into())),
            (Text("attStmt".into()), Map(Default::default())),
            (Text("authData".into()), Bytes(auth)),
        ]
        .into());
        let client = client_data(start, "webauthn.create");
        self.finish(
            start,
            json!({
                "attestationObject":B64.encode(serde_cbor_2::to_vec(&attestation).unwrap()),
                "clientDataJSON":B64.encode(client)
            }),
        )
    }

    fn assertion(&self, start: &Value, counter: u32) -> Value {
        let mut auth = digest(&SHA256, b"localhost").as_ref().to_vec();
        auth.push(0x05);
        auth.extend(counter.to_be_bytes());
        let client = client_data(start, "webauthn.get");
        let signed = [auth.as_slice(), digest(&SHA256, &client).as_ref()].concat();
        let signature = self.key.sign(&SystemRandom::new(), &signed).unwrap();
        self.finish(
            start,
            json!({
                "authenticatorData":B64.encode(auth), "clientDataJSON":B64.encode(client),
                "signature":B64.encode(signature.as_ref())
            }),
        )
    }

    fn finish(&self, start: &Value, response: Value) -> Value {
        let id = B64.encode(self.id.as_bytes());
        json!({"state_id":start["state_id"], "label":"  Laptop  ",
            "credential":{"id":id,"rawId":id,"type":"public-key","response":response,"extensions":{}}})
    }
}

fn client_data(start: &Value, kind: &str) -> Vec<u8> {
    json!({"type":kind,"challenge":start["public_key"]["publicKey"]["challenge"].as_str().unwrap(),
        "origin":"http://localhost:5173","crossOrigin":false})
    .to_string()
    .into_bytes()
}

#[tokio::test]
async fn passkey_sign_in_rotates_sessions_and_account_deletion_invalidates_other_devices() {
    let Some((_serial, pool, valkey)) = connect_real_stack().await else {
        return;
    };
    let state = assemble_state(pool.clone(), valkey);
    let client = Client::new(state.clone());
    let repo = PgAccountRepository::new(pool);
    let key = Passkey::new();
    let handle = format!("ice_{}", &key.id.simple().to_string()[..16]);
    let user =
        json!({"handle":format!(" {} ",handle.to_uppercase()), "display_name":"  Ice Bear "});
    let start = client
        .post("accounts/register/start", user.clone(), 200)
        .await
        .body;
    let options = &start["public_key"]["publicKey"];
    assert_eq!(options["rp"]["id"], "localhost");
    assert_eq!(options["user"]["name"], handle);
    assert_eq!(options["user"]["displayName"], "Ice Bear");
    let finish = key.registration(&start);
    let registered = client
        .post("accounts/register/finish", finish.clone(), 201)
        .await;
    assert!(registered
        .cookie
        .as_ref()
        .unwrap()
        .contains("Max-Age=604800"));
    let first = client.signed_in(&registered, "iced_account_session", "Path=/api/v1");
    assert_eq!(registered.body["handle"], handle);
    assert_eq!(first.get("accounts/me", 200).await["handle"], handle);
    let id: Uuid = serde_json::from_value(registered.body["user_id"].clone()).unwrap();
    let records = repo.list_passkeys(id).await.unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].credential_id, key.id.as_bytes());
    assert_eq!(records[0].label, "Laptop");
    assert!(records[0].last_used_at.is_none());
    assert_eq!(
        client
            .post("accounts/register/finish", finish, 401)
            .await
            .body["error"]["code"],
        "AUTHENTICATION_FAILED"
    );
    client
        .post("accounts/register/start", user.clone(), 400)
        .await;

    let start = client
        .post("accounts/login/start", user.clone(), 200)
        .await
        .body;
    assert_eq!(
        start["public_key"]["publicKey"]["allowCredentials"][0]["id"],
        B64.encode(key.id.as_bytes())
    );
    let assertion = key.assertion(&start, 1);
    let login = first
        .post("accounts/login/finish", assertion.clone(), 200)
        .await;
    let second = client.signed_in(&login, "iced_account_session", "Path=/api/v1");
    assert_ne!(first.cookie, second.cookie);
    assert_ne!(first.csrf, second.csrf);
    assert_eq!(login.body["user_id"], id.to_string());
    let updated = repo.list_passkeys(id).await.unwrap();
    assert!(updated[0].last_used_at.is_some());
    assert_eq!(records[0].passkey_json["cred"]["counter"], 0);
    assert_eq!(updated[0].passkey_json["cred"]["counter"], 1);
    first.get("accounts/me", 401).await;
    client.post("accounts/login/finish", assertion, 401).await;
    let mut settings = state.pow_settings.snapshot();
    settings.registered_link_lifetime_days = 47;
    state.pow_settings.update(settings);
    let me = second.get("accounts/me", 200).await;
    assert_eq!(me["csrf_token"], second.csrf);
    assert_eq!(me["display_name"], "Ice Bear");
    assert_eq!(me["passkey_count"], 1);
    assert_eq!(me["max_link_lifetime_days"], 47);

    let start = client
        .post("accounts/login/start", user.clone(), 200)
        .await
        .body;
    let other_login = client
        .post("accounts/login/finish", key.assertion(&start, 2), 200)
        .await;
    let other = client.signed_in(&other_login, "iced_account_session", "Path=/api/v1");
    let wrong_csrf = Client {
        csrf: other.csrf.clone(),
        ..second.clone()
    };
    wrong_csrf
        .request("DELETE", "accounts/me", Value::Null, 403)
        .await;
    assert_eq!(other.get("accounts/me", 200).await["handle"], handle);
    let deleted = second
        .request("DELETE", "accounts/me", Value::Null, 200)
        .await;
    assert_eq!(deleted.body["deleted"], true);
    assert!(deleted.cookie.unwrap().contains("Max-Age=0"));
    assert!(repo.get_user_by_handle(&handle).await.unwrap().is_none());
    assert!(repo.list_passkeys(id).await.unwrap().is_empty());
    second.get("accounts/me", 401).await;
    other.get("accounts/links", 401).await;
    client.post("accounts/login/start", user, 401).await;
}

#[tokio::test]
async fn credential_collision_rolls_back_the_handle_and_stale_updates_leave_the_key_intact() {
    let Some((_serial, pool, _)) = connect_real_stack().await else {
        return;
    };
    let repo = PgAccountRepository::new(pool);
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();
    let handle = second.simple().to_string();
    let cred = Uuid::new_v4().as_bytes().to_vec();
    let initial = json!({"counter":0});
    let updated = json!({"counter":1});
    let owner = repo
        .create_user(first, &first.simple().to_string(), "First")
        .await
        .unwrap();
    let stored = repo
        .add_passkey(owner.id, cred.clone(), initial.clone(), "Tablet")
        .await
        .unwrap();
    assert_eq!(stored.user_id, first);
    assert!(matches!(
        repo.create_user_with_passkey(
            second,
            &handle,
            "Other",
            cred.clone(),
            initial.clone(),
            "Other"
        )
        .await,
        Err(StorageError::IdCollision)
    ));
    assert!(repo.get_user_by_handle(&handle).await.unwrap().is_none());
    assert!(!repo
        .update_passkey_json_cas(second, &cred, &initial, updated.clone())
        .await
        .unwrap());
    assert!(repo
        .update_passkey_json_cas(first, &cred, &initial, updated.clone())
        .await
        .unwrap());
    assert!(!repo
        .update_passkey_json_cas(first, &cred, &initial, json!({"counter":2}))
        .await
        .unwrap());
    let saved = repo.list_passkeys(first).await.unwrap();
    assert_eq!(saved[0].id, stored.id);
    assert_eq!(saved[0].passkey_json, updated);
    assert!(repo.delete_user(first).await.unwrap());
    assert!(!repo.delete_user(first).await.unwrap());
}

pub(super) async fn register(client: &Client) -> Client {
    let key = Passkey::new();
    let user = json!({"handle":key.id.simple().to_string()});
    let start = client.post("accounts/register/start", user, 200).await.body;
    let registered = client
        .post("accounts/register/finish", key.registration(&start), 201)
        .await;
    client.signed_in(&registered, "iced_account_session", "Path=/api/v1")
}

#[tokio::test]
async fn invalid_or_withdrawn_credentials_never_issue_a_session() {
    let Some((_serial, pool, valkey)) = connect_real_stack().await else {
        return;
    };
    let client = Client::new(assemble_state(pool.clone(), valkey));
    let repo = PgAccountRepository::new(pool.clone());
    let key = Passkey::new();
    let handle = key.id.simple().to_string();
    let user = json!({"handle":handle,"display_name":"a".repeat(65)});
    for bad in ["Aa", "a!a", &"a".repeat(33)] {
        let reply = client
            .post("accounts/register/start", json!({"handle":bad}), 400)
            .await;
        assert_eq!(reply.body["error"]["code"], "BAD_REQUEST");
    }
    let start = client
        .post("accounts/register/start", user.clone(), 200)
        .await
        .body;
    assert_eq!(
        start["public_key"]["publicKey"]["user"]["displayName"],
        handle
    );
    let valid = key.registration(&start);
    let mut invalid = valid.clone();
    invalid["credential"]["response"]["attestationObject"] = json!(B64.encode([0]));
    let failed = client.post("accounts/register/finish", invalid, 401).await;
    assert!(failed.body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("attestation"));
    client.post("accounts/register/finish", valid, 401).await;
    assert!(repo.get_user_by_handle(&handle).await.unwrap().is_none());

    let start = client
        .post("accounts/register/start", user.clone(), 200)
        .await
        .body;
    let pending = client
        .post("accounts/register/start", user.clone(), 200)
        .await
        .body;
    let account = client
        .post("accounts/register/finish", key.registration(&start), 201)
        .await;
    let id: Uuid = serde_json::from_value(account.body["user_id"].clone()).unwrap();
    // Two tabs may start registration before either has completed it.
    let collision = client
        .post(
            "accounts/register/finish",
            Passkey::new().registration(&pending),
            400,
        )
        .await;
    assert_eq!(collision.body["error"]["code"], "BAD_REQUEST");
    assert_eq!(
        repo.get_user_by_handle(&handle).await.unwrap().unwrap().id,
        id
    );

    let start = client
        .post("accounts/login/start", user.clone(), 200)
        .await
        .body;
    let valid = key.assertion(&start, 1);
    let mut invalid = valid.clone();
    invalid["credential"]["response"]["signature"] = json!(B64.encode([0; 64]));
    let failed = client.post("accounts/login/finish", invalid, 401).await;
    assert!(failed.body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("verification failed"));
    client.post("accounts/login/finish", valid, 401).await;
    assert!(repo.list_passkeys(id).await.unwrap()[0]
        .last_used_at
        .is_none());

    let start = client
        .post("accounts/login/start", user.clone(), 200)
        .await
        .body;
    sqlx::query("DELETE FROM passkey_credentials WHERE user_id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    let failed = client
        .post("accounts/login/finish", key.assertion(&start, 1), 401)
        .await;
    assert!(failed.body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("no longer registered"));
    client.post("accounts/login/start", user, 401).await;
}

#[tokio::test]
async fn unreadable_challenges_and_account_sessions_fail_closed() {
    use iced_storage::EphemeralStore;
    let Some((_serial, pool, valkey)) = connect_real_stack().await else {
        return;
    };
    let client = Client::new(assemble_state(pool, valkey.clone()));
    let key = Passkey::new();
    let user = json!({"handle":key.id.simple().to_string()});
    let start = client
        .post("accounts/register/start", user.clone(), 200)
        .await
        .body;
    let state_id = start["state_id"].as_str().unwrap();
    valkey
        .set_ex(&format!("wa:reg:{state_id}"), "corrupt", 60)
        .await
        .unwrap();
    let reply = client
        .post("accounts/register/finish", key.registration(&start), 401)
        .await;
    assert_eq!(reply.body["error"]["message"], "Malformed challenge state.");
    let start = client
        .post("accounts/register/start", user.clone(), 200)
        .await
        .body;
    let registered = client
        .post("accounts/register/finish", key.registration(&start), 201)
        .await;
    let signed = client.signed_in(&registered, "iced_account_session", "Path=/api/v1");
    let start = client.post("accounts/login/start", user, 200).await.body;
    let state_id = start["state_id"].as_str().unwrap();
    valkey
        .set_ex(&format!("wa:auth:{state_id}"), "corrupt", 60)
        .await
        .unwrap();
    let failed = client
        .post("accounts/login/finish", key.assertion(&start, 1), 401)
        .await;
    assert_eq!(
        failed.body["error"]["message"],
        "Malformed challenge state."
    );
    let token = signed.cookie.split_once('=').unwrap().1;
    let session = iced_security::session_store_key("acct", token);
    valkey.set_ex(&session, "corrupt", 60).await.unwrap();
    assert_eq!(
        signed.get("accounts/me", 401).await["error"]["message"],
        "Malformed account session."
    );
    valkey.del(&session).await.unwrap();
    assert!(valkey
        .outbox_enqueue(
            &session,
            &format!("{session}:pending"),
            "id",
            "wrong type",
            1,
            60,
            0
        )
        .await
        .unwrap());
    assert_eq!(
        signed.get("accounts/me", 503).await["error"]["code"],
        "SERVICE_UNAVAILABLE"
    );
    signed
        .post(
            "links/preview",
            json!({"url":"https://example.org/doc"}),
            503,
        )
        .await;
}

#[tokio::test]
async fn losing_postgres_mid_challenge_never_signs_in_or_confirms_account_deletion() {
    let Some((_serial, pool, valkey)) = connect_real_stack().await else {
        return;
    };
    let state = assemble_state(pool.clone(), valkey);
    let client = Client::new(state.clone());
    let key = Passkey::new();
    let user = json!({"handle":key.id.simple().to_string()});
    let start = client
        .post("accounts/register/start", user.clone(), 200)
        .await
        .body;
    let registered = client
        .post("accounts/register/finish", key.registration(&start), 201)
        .await;
    let signed = client.signed_in(&registered, "iced_account_session", "Path=/api/v1");
    let token = signed.cookie.split_once('=').unwrap().1;
    let session = state.accounts.validate_session(token, None).await.unwrap();
    let login = client
        .post("accounts/login/start", user.clone(), 200)
        .await
        .body;
    let pending = client
        .post(
            "accounts/register/start",
            json!({"handle":Uuid::new_v4().simple().to_string()}),
            200,
        )
        .await
        .body;

    pool.close().await;
    for (path, body, message) in [
        (
            "login/finish",
            key.assertion(&login, 1),
            "Failed to load passkeys.",
        ),
        (
            "register/finish",
            Passkey::new().registration(&pending),
            "Failed to create account.",
        ),
        ("register/start", user.clone(), "Account lookup failed."),
        ("login/start", user, "Account lookup failed."),
    ] {
        let reply = client.post(&format!("accounts/{path}"), body, 500).await;
        assert_eq!(reply.body["error"]["message"], message);
    }
    assert_eq!(
        state.accounts.get_me(&session).await.unwrap_err().code,
        iced_common::ErrorCode::InternalError
    );
    let failed = state
        .accounts
        .delete_account(session.user_id, token)
        .await
        .unwrap_err();
    assert_eq!(failed.message, "Account deletion failed.");
    // The local session was revoked before the database write failed.
    assert_eq!(
        signed.get("accounts/me", 401).await["error"]["code"],
        "UNAUTHORIZED"
    );
}
