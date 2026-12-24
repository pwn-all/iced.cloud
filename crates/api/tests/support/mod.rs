//! Connection details for the tests that need a real PostgreSQL and Valkey.

use sqlx::PgPool;

const MARKER: &str = "iced_disposable_test_store";

/// Returns `DATABASE_URL` and `VALKEY_URL`, or `None` to skip the test when one is not set.
///
/// The tests overwrite runtime settings, empty tables and run the real cleanup. They therefore
/// accept only stores that were empty when the tests first used them.
pub async fn stack_urls() -> Option<(String, String)> {
    static CHECKED: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    let read = |name: &str| {
        let value = std::env::var(name).ok().filter(|v| !v.trim().is_empty());
        if value.is_none() {
            eprintln!("Skipping: {name} not set");
        }
        value
    };
    let urls = (read("DATABASE_URL")?, read("VALKEY_URL")?);
    CHECKED
        .get_or_init(|| async {
            let pool = PgPool::connect(&urls.0).await.expect("connect PostgreSQL");
            claim_database(&pool).await.unwrap();
            pool.close().await;
            claim_valkey(&urls.1).await.unwrap();
        })
        .await;
    Some(urls)
}

/// Mark an empty database as ours. Refuse one that holds tables of somebody else.
pub async fn claim_database(pool: &PgPool) -> Result<(), String> {
    let (name, empty, marked): (String, bool, bool) = sqlx::query_as(
        "SELECT current_database()::text,
                NOT EXISTS (SELECT 1 FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema')),
                to_regclass('public.' || $1) IS NOT NULL",
    )
    .bind(MARKER)
    .fetch_one(pool)
    .await
    .expect("inspect PostgreSQL");
    // The name every documented installation uses, which is still empty before its first start
    if name == "iced_cloud" || !(empty || marked) {
        return Err(format!(
            "DATABASE_URL points to `{name}`, which may belong to an installation. These tests \
             change settings and delete data: give them a new, empty database."
        ));
    }
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE TABLE IF NOT EXISTS public.{MARKER} ()"
    )))
    .execute(pool)
    .await
    .expect("mark the test database");
    Ok(())
}

async fn claim_valkey(url: &str) -> Result<(), String> {
    let mut con = redis::Client::open(url)
        .expect("valid VALKEY_URL")
        .get_multiplexed_async_connection()
        .await
        .expect("connect Valkey");
    // Lists every numbered database: Pub/Sub messages reach all of them
    let keyspace: String = redis::cmd("INFO")
        .arg("keyspace")
        .query_async(&mut con)
        .await
        .expect("inspect Valkey");
    let marked: bool = redis::cmd("EXISTS")
        .arg(MARKER)
        .query_async(&mut con)
        .await
        .expect("inspect Valkey");
    if keyspace.contains(":keys=") && !marked {
        return Err(
            "VALKEY_URL points to a store with data in it, which may belong to an installation. \
             Give these tests an empty one of their own."
                .into(),
        );
    }
    redis::cmd("SET")
        .arg(MARKER)
        .arg(1)
        .exec_async(&mut con)
        .await
        .expect("mark the test store");
    Ok(())
}
