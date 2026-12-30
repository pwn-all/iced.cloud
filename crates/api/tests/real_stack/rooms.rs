use super::*;

#[tokio::test]
async fn host_actions_require_the_capability_and_old_invitations_stop_working() {
    let Some((_serial, pool, valkey)) = connect_real_stack().await else {
        return;
    };
    let state = assemble_state(pool, valkey);
    let client = Client::new(state.clone());
    let offender = Client::new(state.clone());
    let room = client
        .post(
            "rooms",
            json!({"connection_mode":"local_network_only"}),
            201,
        )
        .await
        .body;
    let id = &room["room_id"];
    let host = json!({"room_id":id,"host_token":room["host_token"]});
    for action in ["unlock", "close", "ice", "rotate"] {
        let reply = client
            .post(
                &format!("rooms/{action}"),
                json!({"room_id":id,"host_token":"wrong"}),
                401,
            )
            .await;
        assert_eq!(reply.body["error"]["code"], "UNAUTHORIZED");
    }
    let ice = client.post("rooms/ice", host.clone(), 200).await.body;
    assert_eq!(ice["ice_servers"], json!([]));
    for _ in 0..3 {
        state
            .rooms
            .record_failed_auth_attempt(id.as_str().unwrap(), offender.peer.ip())
            .await
            .unwrap();
    }
    let frozen = client
        .post("rooms/admission", json!({"room_id":id}), 423)
        .await;
    assert_eq!(frozen.body["error"]["code"], "ROOM_FROZEN");
    let unlocked = client.post("rooms/unlock", host.clone(), 200).await.body;
    assert_eq!(unlocked["state"], "waiting_for_peers");
    client
        .post("rooms/admission", json!({"room_id":id}), 200)
        .await;
    offender
        .post("rooms/admission", json!({"room_id":id}), 429)
        .await;
    let rotated = client.post("rooms/rotate", host, 200).await.body;
    let next = rotated["new_room_id"].as_str().unwrap();
    assert_ne!(id, next);
    let admission = |id: &str| json!({"room_id":id});
    let denied = client
        .post("rooms/admission", admission(id.as_str().unwrap()), 404)
        .await;
    assert_eq!(denied.body["error"]["code"], "ROOM_UNAVAILABLE");
    let admitted = client
        .post("rooms/admission", admission(next), 200)
        .await
        .body;
    assert!(!admitted["admission_token"].as_str().unwrap().is_empty());
    assert!(admitted.get("host_token").is_none());
    let closed = client
        .post(
            "rooms/close",
            json!({"room_id":next,"host_token":room["host_token"]}),
            200,
        )
        .await;
    assert_eq!(closed.body["closed"], true);
    client.post("rooms/admission", admission(next), 404).await;
}
