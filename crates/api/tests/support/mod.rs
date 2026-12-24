//! Connection details for the tests that need a real PostgreSQL and Valkey.

/// Returns `DATABASE_URL` and `VALKEY_URL`, or `None` to skip the test when one is not set.
///
/// The tests overwrite runtime settings and run the real cleanup, so they refuse the database
/// name that every installation uses.
pub fn stack_urls() -> Option<(String, String)> {
    let read = |name: &str| {
        let value = std::env::var(name).ok().filter(|v| !v.trim().is_empty());
        if value.is_none() {
            eprintln!("Skipping: {name} not set");
        }
        value
    };
    let urls = (read("DATABASE_URL")?, read("VALKEY_URL")?);
    assert!(
        !names_an_installation(&urls.0),
        "DATABASE_URL names the database `iced_cloud` of an installation. These tests change \
         settings and delete data: give them a database of their own."
    );
    Some(urls)
}

pub fn names_an_installation(database_url: &str) -> bool {
    url::Url::parse(database_url).is_ok_and(|url| url.path() == "/iced_cloud")
}
