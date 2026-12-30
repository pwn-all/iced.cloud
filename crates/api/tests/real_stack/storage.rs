use super::*;
use chrono::{Duration, Utc};
use iced_common::ReputationVerdict;
use iced_storage::{
    AnalyticsEvent, AtomicHostClaim, AtomicHostClaimOutcome, DomainReputationRecord,
    DomainReputationStore, EphemeralError, EphemeralStore, FencedCasOutcome, MemoryEphemeralStore,
    PgDomainReputationStore,
};
use std::sync::Arc;

async fn check_host_fencing(store: &dyn EphemeralStore) {
    let prefix = format!("test:{{{}}}", Uuid::new_v4());
    let mut claim = AtomicHostClaim {
        state_key: format!("{prefix}:room"),
        gen_key: format!("{prefix}:gen"),
        lease_key: format!("{prefix}:lease"),
        expected_state: "created".into(),
        next_state: Some(("online".into(), 60)),
        node_id: "bad node".into(),
        host_peer_id: "host".into(),
        lease_ttl_secs: 120,
        gen_ttl_secs: 300,
    };
    let state = claim.state_key.as_str();
    let lease = claim.lease_key.as_str();
    assert!(matches!(
        store.atomic_claim_host_lease(&claim).await,
        Err(EphemeralError::InvalidInput(_))
    ));
    claim.node_id = "node-a".into();
    assert_eq!(
        store.atomic_claim_host_lease(&claim).await.unwrap(),
        AtomicHostClaimOutcome::RoomMissing
    );
    store.set_ex(state, "created", 90).await.unwrap();
    let AtomicHostClaimOutcome::Claimed {
        generation,
        lease_json,
        previous_lease_json,
    } = store.atomic_claim_host_lease(&claim).await.unwrap()
    else {
        panic!("host not admitted")
    };
    assert_eq!(generation, 1);
    assert_eq!(previous_lease_json, None);
    assert_eq!(
        store.atomic_claim_host_lease(&claim).await.unwrap(),
        AtomicHostClaimOutcome::StateConflict
    );
    let ttl = store.ttl_secs(lease).await.unwrap().unwrap();
    assert!((55..=60).contains(&ttl));
    for (token, current, result) in [
        ("other", "online", FencedCasOutcome::FencedOut),
        (
            lease_json.as_str(),
            "created",
            FencedCasOutcome::StateConflict,
        ),
    ] {
        assert_eq!(
            store
                .atomic_fenced_cas_while_holding_lease(lease, state, token, current, "closed", 60)
                .await
                .unwrap(),
            result
        );
        assert_eq!(
            store
                .atomic_fenced_release_and_cas(
                    lease,
                    state,
                    token,
                    Some(current),
                    Some(("closed", 60))
                )
                .await
                .unwrap(),
            result
        );
        assert_eq!(store.get(state).await.unwrap().as_deref(), Some("online"));
        assert_eq!(store.get(lease).await.unwrap().as_ref(), Some(&lease_json));
    }
    assert_eq!(
        store
            .atomic_fenced_cas_while_holding_lease(lease, state, &lease_json, "online", "live", 60)
            .await
            .unwrap(),
        FencedCasOutcome::Applied
    );
    assert_eq!(
        store
            .atomic_fenced_release_and_cas(
                lease,
                state,
                &lease_json,
                Some("live"),
                Some(("offline", 60))
            )
            .await
            .unwrap(),
        FencedCasOutcome::Applied
    );
    assert_eq!(store.get(lease).await.unwrap(), None);
    assert_eq!(store.get(state).await.unwrap().as_deref(), Some("offline"));
    assert_eq!(
        store
            .del_many(&[state, lease, &claim.gen_key])
            .await
            .unwrap(),
        2
    );
}

#[tokio::test]
async fn stale_host_or_state_cannot_release_or_edit_a_live_room_in_memory() {
    check_host_fencing(&MemoryEphemeralStore::new(Arc::new(iced_core::SystemClock))).await;
}

#[tokio::test]
async fn stale_host_or_state_cannot_release_or_edit_a_live_room_in_valkey() {
    let Some((_serial, _, store)) = connect_real_stack().await else {
        return;
    };
    check_host_fencing(store.as_ref()).await;
}

#[tokio::test]
async fn domain_rescan_updates_threats_preserves_known_age_and_expires_after_cutoff() {
    let Some((_serial, pool, _)) = connect_real_stack().await else {
        return;
    };
    let store = PgDomainReputationStore::new(pool);
    let now = chrono::DateTime::from_timestamp(Utc::now().timestamp(), 0).unwrap();
    let mut scan = DomainReputationRecord {
        host: format!("{}.example.org", Uuid::new_v4()),
        registrable_domain: "example.org".into(),
        verdict: ReputationVerdict::Suspicious,
        reasons: vec!["recent".into()],
        registered_at: Some(now - Duration::days(105)),
        domain_age_days: Some(5),
        vt_malicious: Some(0),
        vt_suspicious: Some(1),
        gsb_flagged: false,
        quad9_blocked: true,
        cf_malware_blocked: false,
        last_scanned_at: now - Duration::days(100),
    };
    store.upsert_domain(&scan).await.unwrap();
    let old = store.get_domain(&scan.host).await.unwrap().unwrap();
    assert_eq!(old.verdict, ReputationVerdict::Suspicious);
    assert_eq!(old.reasons, ["recent"]);
    scan.verdict = ReputationVerdict::Unknown;
    scan.reasons.clear();
    scan.registered_at = None;
    scan.domain_age_days = None;
    scan.quad9_blocked = false;
    scan.vt_suspicious = None;
    scan.last_scanned_at += Duration::days(1);
    store.upsert_domain(&scan).await.unwrap();
    store.purge_older_than(scan.last_scanned_at).await.unwrap();
    let saved = store.get_domain(&scan.host).await.unwrap().unwrap();
    assert_eq!(saved.verdict, ReputationVerdict::Unknown);
    assert_eq!(saved.registered_at, Some(now - Duration::days(105)));
    assert_eq!(saved.domain_age_days, Some(5));
    assert!(!saved.quad9_blocked);
    assert!(saved.reasons.is_empty());
    assert_eq!(saved.vt_suspicious, None);
    store
        .purge_older_than(scan.last_scanned_at + Duration::microseconds(1))
        .await
        .unwrap();
    assert!(store.get_domain(&scan.host).await.unwrap().is_none());
}

#[tokio::test]
async fn conflicting_country_policies_do_not_partially_apply_in_memory() {
    use iced_common::LinkStatus;
    use iced_storage::{LinkPolicyUpdate, LinkRepository, MemoryLinkRepository, StorageError};
    let repo = MemoryLinkRepository::new();
    let id = super::super::insert_link(&repo, Duration::hours(1)).await;
    let edit = LinkPolicyUpdate {
        status: Some(LinkStatus::Paused),
        geo_allow_countries: Some(vec!["DE".into()]),
        geo_block_countries: Some(vec!["US".into()]),
        ..Default::default()
    };
    assert!(matches!(
        repo.update_policies(&id, Utc::now(), edit).await,
        Err(StorageError::Conflict(_))
    ));
    let link = repo.get_link(&id).await.unwrap().unwrap();
    assert_eq!(link.status, LinkStatus::Active);
    assert!(link.geo_allow_countries.is_empty());
    assert!(link.geo_block_countries.is_empty());
}

#[tokio::test]
async fn retrying_link_creation_cannot_overwrite_the_owner_or_verifier() {
    use iced_storage::{LinkRepository, MemoryLinkRepository};
    let repo = MemoryLinkRepository::new();
    let mut link = super::super::link_record(Duration::hours(1));
    let owner = Uuid::new_v4();
    link.owner_user_id = Some(owner);
    let id = link.id.clone();
    repo.reserve_issued_id(&id, iced_common::ResourceType::Link)
        .await
        .unwrap();
    repo.create_link(link.clone()).await.unwrap();
    let mut conflicting = link.clone();
    conflicting.owner_user_id = None;
    conflicting.admin_verifier.fill(9);
    assert!(repo.create_link(conflicting).await.is_err());
    let saved = repo.get_link(&id).await.unwrap().unwrap();
    assert_eq!(saved.owner_user_id, Some(owner));
    assert_eq!(saved.admin_verifier, link.admin_verifier);
    assert_eq!(repo.list_user_links(owner).await.unwrap()[0].id, id);
    assert!(repo.delete_link_permanently(&id).await.unwrap());
    assert!(repo.list_user_links(owner).await.unwrap().is_empty());
    assert!(repo
        .reserve_issued_id(&id, iced_common::ResourceType::Room)
        .await
        .is_err());
}

#[tokio::test]
async fn a_link_cannot_replace_a_room_reservation() {
    use iced_storage::{LinkRepository, MemoryLinkRepository};
    let repo = MemoryLinkRepository::new();
    let link = super::super::link_record(Duration::hours(1));
    let id = link.id.clone();
    repo.reserve_issued_id(&id, iced_common::ResourceType::Room)
        .await
        .unwrap();
    assert!(repo.create_link(link).await.is_err());
    assert_eq!(
        repo.lookup_issued_id_type(&id).await.unwrap(),
        Some(iced_common::ResourceType::Room)
    );
    assert!(repo.get_link(&id).await.unwrap().is_none());
}

fn successful_open(id: &str, timestamp: chrono::DateTime<Utc>) -> AnalyticsEvent {
    AnalyticsEvent {
        link_id: id.into(),
        timestamp,
        successful_open: true,
        allowed_request: true,
        blocked_request: false,
        rejected_bot: false,
        country: Some("DE".into()),
        os: None,
        browser_family: None,
        device_category: None,
        referrer_host: None,
        is_direct: true,
        attribution: vec![],
    }
}

#[tokio::test]
async fn expiry_wipes_only_finished_links_and_keeps_analytics_until_retention_ends() {
    use iced_common::LinkStatus;
    use iced_storage::{
        AnalyticsGranularity, LinkPolicyUpdate, LinkRepository, MemoryLinkRepository, StorageError,
    };
    let repo = MemoryLinkRepository::new();
    let id = super::super::insert_link(&repo, Duration::hours(1)).await;
    let original = repo.get_link(&id).await.unwrap().unwrap();
    repo.record_analytics(successful_open(&id, original.created_at))
        .await
        .unwrap();
    for status in [
        LinkStatus::Deleted,
        LinkStatus::BlockedMalicious,
        LinkStatus::Expired,
    ] {
        let edit = LinkPolicyUpdate {
            status: Some(status),
            ..Default::default()
        };
        assert!(matches!(
            repo.update_policies(&id, Utc::now(), edit).await,
            Err(StorageError::Conflict(_))
        ));
    }
    assert_eq!(
        repo.purge_expired(original.expires_at - Duration::seconds(1))
            .await
            .unwrap(),
        (0, 0)
    );
    assert!(repo
        .get_link(&id)
        .await
        .unwrap()
        .unwrap()
        .envelope
        .is_some());
    assert_eq!(
        repo.purge_expired(original.expires_at).await.unwrap(),
        (1, 0)
    );
    let wiped = repo.get_link(&id).await.unwrap().unwrap();
    assert_eq!(wiped.status, LinkStatus::Expired);
    assert!(wiped.envelope.is_none());
    let retained = repo
        .get_analytics(&id, AnalyticsGranularity::Hour)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retained.total_successful_opens, 1);
    assert_eq!(
        repo.purge_expired(original.max_expires_at).await.unwrap(),
        (0, 1)
    );
    assert!(repo.get_link(&id).await.unwrap().is_none());
    assert!(repo
        .get_analytics(&id, AnalyticsGranularity::Hour)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn postgres_stale_expiry_and_stale_admin_key_writes_are_harmless() {
    use iced_storage::{LinkRepository, PgLinkRepository, StorageError};
    let Some((_serial, pool, _)) = connect_real_stack().await else {
        return;
    };
    let repo = PgLinkRepository::new(pool);
    for verdict in [
        ReputationVerdict::Unknown,
        ReputationVerdict::Suspicious,
        ReputationVerdict::Malicious,
    ] {
        let mut record = super::super::link_record(Duration::hours(1));
        record.reputation_verdict = verdict;
        let id = record.id.clone();
        repo.reserve_issued_id(&id, iced_common::ResourceType::Link)
            .await
            .unwrap();
        repo.create_link(record).await.unwrap();
        let initial = repo.get_link(&id).await.unwrap().unwrap();
        assert_eq!(initial.reputation_verdict, verdict);
        let version = initial.admin_key_version;
        assert_eq!(
            repo.rotate_admin_verifier(&id, version, vec![4; 32])
                .await
                .unwrap(),
            version + 1
        );
        assert!(matches!(
            repo.rotate_admin_verifier(&id, version, vec![8; 32]).await,
            Err(StorageError::Conflict(_))
        ));
        assert!(!repo
            .expire_and_wipe_destination(&id, initial.expires_at - Duration::seconds(1))
            .await
            .unwrap());
        let current = repo.get_link(&id).await.unwrap().unwrap();
        assert_eq!(current.admin_verifier, vec![4; 32]);
        assert!(current.envelope.is_some());
        assert!(repo
            .expire_and_wipe_destination(&id, initial.expires_at)
            .await
            .unwrap());
        assert!(repo
            .get_link(&id)
            .await
            .unwrap()
            .unwrap()
            .envelope
            .is_none());
    }
}

#[tokio::test]
async fn late_opens_cannot_recreate_analytics_after_permanent_deletion() {
    use iced_storage::{AnalyticsGranularity, LinkRepository, MemoryLinkRepository};
    let repo = MemoryLinkRepository::new();
    let id = super::super::insert_link(&repo, Duration::hours(1)).await;
    let pending = successful_open(&id, Utc::now());
    assert!(repo.delete_link_permanently(&id).await.unwrap());
    let write = repo.record_analytics(pending).await;
    assert!(repo
        .get_analytics(&id, AnalyticsGranularity::Hour)
        .await
        .unwrap()
        .is_none());
    assert!(matches!(write, Err(iced_storage::StorageError::NotFound)));
}

async fn check_analytics_buckets(repo: &dyn iced_storage::LinkRepository) {
    use iced_storage::AnalyticsGranularity::{Day, Hour, Minute};
    let id = super::super::insert_link(repo, Duration::hours(1)).await;
    let midnight = Utc::now()
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .unwrap()
        .and_utc();
    let first = AnalyticsEvent {
        is_direct: false,
        referrer_host: Some("example.org".into()),
        ..successful_open(&id, midnight - Duration::seconds(1))
    };
    let blocked = AnalyticsEvent {
        successful_open: false,
        allowed_request: false,
        blocked_request: true,
        rejected_bot: true,
        country: Some("AU".into()),
        ..successful_open(&id, midnight + Duration::seconds(59))
    };
    let denied = AnalyticsEvent {
        rejected_bot: false,
        timestamp: midnight + Duration::minutes(1),
        ..blocked.clone()
    };
    for event in [
        blocked,
        first,
        denied,
        successful_open(&id, midnight),
        successful_open(&id, midnight + Duration::minutes(1)),
        successful_open(&id, midnight + Duration::hours(1)),
    ] {
        repo.record_analytics(event).await.unwrap();
    }

    for (unit, expected) in [
        (Minute, vec![(-1, 1, 0), (0, 1, 1), (1, 1, 1), (60, 1, 0)]),
        (Hour, vec![(-60, 1, 0), (0, 2, 2), (60, 1, 0)]),
        (Day, vec![(-1440, 1, 0), (0, 3, 2)]),
    ] {
        let summary = repo.get_analytics(&id, unit).await.unwrap().unwrap();
        assert_eq!(summary.granularity, unit);
        assert_eq!(summary.total_successful_opens, 4);
        assert_eq!(summary.direct_traffic, 3);
        assert_eq!(summary.blocked_requests, 2);
        assert_eq!(summary.rejected_bot_requests, 1);
        assert_eq!(summary.countries.len(), 1);
        assert_eq!(summary.countries[0].label, "DE");
        assert_eq!(summary.countries[0].count, 4);
        assert_eq!(summary.timeseries.len(), expected.len());
        for (bucket, (minutes, opens, denied)) in summary.timeseries.iter().zip(expected) {
            assert_eq!(bucket.bucket_start, midnight + Duration::minutes(minutes));
            assert_eq!(bucket.bucket_hour, bucket.bucket_start);
            assert_eq!(bucket.successful_opens, opens);
            assert_eq!(bucket.blocked_requests, denied);
        }
    }
}

#[tokio::test]
async fn memory_rolls_up_opens_and_blocks_across_utc_midnight() {
    check_analytics_buckets(&iced_storage::MemoryLinkRepository::new()).await;
}

#[tokio::test]
async fn postgres_rolls_up_opens_and_blocks_across_utc_midnight() {
    let Some((_serial, pool, _)) = connect_real_stack().await else {
        return;
    };
    check_analytics_buckets(&iced_storage::PgLinkRepository::new(pool)).await;
}

#[tokio::test]
async fn new_labels_over_the_limit_share_a_bucket_but_known_labels_keep_counting() {
    use iced_storage::{AnalyticsGranularity, LinkRepository, MemoryLinkRepository};
    let repo = MemoryLinkRepository::new();
    let id = super::super::insert_link(&repo, Duration::hours(1)).await;
    let mut event = successful_open(&id, Utc::now());
    event.is_direct = false;
    for label in (0..502).chain([0, 499]) {
        event.referrer_host = Some(format!("r{label}.example"));
        repo.record_analytics(event.clone()).await.unwrap();
    }
    let summary = repo
        .get_analytics(&id, AnalyticsGranularity::Hour)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(summary.referrers.len(), 501);
    let count = |label| {
        summary
            .referrers
            .iter()
            .find(|r| r.label == label)
            .map(|r| r.count)
    };
    assert_eq!(count("other"), Some(2));
    assert_eq!(count("r0.example"), Some(2));
    assert_eq!(count("r499.example"), Some(2));
    assert_eq!(count("r500.example"), None);
    assert_eq!(summary.countries[0].count, 504);
}

#[track_caller]
fn database_error<T>(result: Result<T, iced_storage::StorageError>) {
    assert!(matches!(
        result,
        Err(iced_storage::StorageError::Database(_))
    ));
}

#[tokio::test]
async fn postgres_outage_cannot_be_mistaken_for_unused_ids_or_empty_records() {
    use iced_common::ResourceType;
    use iced_storage::{
        AdminRepository, AnalyticsGranularity, LinkRepository, PgAdminRepository, PgLinkRepository,
    };
    let Some((_serial, pool, _)) = connect_real_stack().await else {
        return;
    };
    let links = PgLinkRepository::new(pool.clone());
    let admin = PgAdminRepository::new(pool.clone());
    let domains = PgDomainReputationStore::new(pool.clone());
    let id = super::super::insert_link(&links, Duration::hours(1)).await;
    assert_eq!(
        links.lookup_issued_id_type(&id).await.unwrap(),
        Some(ResourceType::Link)
    );
    assert!(links.is_reportable_link(&id, Utc::now()).await.unwrap());
    pool.close().await;

    database_error(links.health_check().await);
    database_error(links.lookup_issued_id_type(&id).await);
    database_error(links.reserve_issued_id(&id, ResourceType::Room).await);
    database_error(links.get_link(&id).await);
    database_error(links.is_reportable_link(&id, Utc::now()).await);
    database_error(links.get_analytics(&id, AnalyticsGranularity::Hour).await);
    database_error(links.list_user_links(Uuid::new_v4()).await);
    database_error(admin.get_config().await);
    database_error(admin.get_pow_settings_versioned().await);
    database_error(admin.get_abuse_report(Uuid::new_v4()).await);
    database_error(domains.get_domain("example.org").await);
}

#[tokio::test]
async fn postgres_outage_cannot_acknowledge_writes_or_cleanup() {
    use iced_storage::{LinkRepository, PgLinkRepository};
    let Some((_serial, pool, _)) = connect_real_stack().await else {
        return;
    };
    let links = PgLinkRepository::new(pool.clone());
    let domains = PgDomainReputationStore::new(pool.clone());
    let id = super::super::insert_link(&links, Duration::hours(1)).await;
    let link = links.get_link(&id).await.unwrap().unwrap();
    pool.close().await;

    database_error(
        links
            .rotate_admin_verifier(&id, link.admin_key_version, vec![7; 32])
            .await,
    );
    database_error(
        links
            .record_analytics(successful_open(&id, Utc::now()))
            .await,
    );
    database_error(
        links
            .expire_and_wipe_destination(&id, link.expires_at)
            .await,
    );
    database_error(links.delete_link_permanently(&id).await);
    database_error(links.try_acquire_cleanup_advisory_lock().await);
    database_error(links.purge_expired(link.max_expires_at).await);
    database_error(domains.purge_older_than(Utc::now()).await);
}
