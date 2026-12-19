//! New versions of DeltaScope: the number of the latest release on GitHub, asked once a day when the
//! user agreed to it, or when they ask. Nothing is downloaded or installed: the window points to the
//! page of the release.

use crate::json::Json;
use crate::net;

/// Major, minor, patch.
pub type Version = (u32, u32, u32);

/// The project on GitHub, from Cargo.toml ("https://github.com/<owner>/<name>").
const REPOSITORY: &str = env!("CARGO_PKG_REPOSITORY");
const _: () = assert!(!REPOSITORY.is_empty(), "Cargo.toml: the repository is needed for the pages of the releases");
const API_HOST: &str = "api.github.com";
/// The time between two checks at start, in FILETIME ticks: a day.
const EVERY: u64 = 24 * 3600 * 10_000_000;

/// "1.2.3" or "v1.2.3"; None for anything else (a pre-release, for example).
pub fn parse(text: &str) -> Option<Version> {
    let text = text.strip_prefix('v').unwrap_or(text);
    let mut parts = text.split('.').map(|p| p.bytes().all(|b| b.is_ascii_digit()).then(|| p.parse::<u32>().ok()).flatten());
    let v = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(v)
}

/// This version of DeltaScope.
pub fn current() -> Version {
    parse(env!("CARGO_PKG_VERSION")).expect("the version in Cargo.toml")
}

pub fn text((major, minor, patch): Version) -> String {
    format!("{}.{}.{}", major, minor, patch)
}

/// The page of a release, with its files.
pub fn release_page(v: Version) -> String {
    format!("{}/releases/tag/v{}", REPOSITORY, text(v))
}

/// Whether the check at start is due: `last` (FILETIME) was a day ago or more, or the clock went
/// back since.
pub fn due(last: u64, now: u64) -> bool {
    now < last || now - last >= EVERY
}

/// The version of the latest release, which the GitHub API gives.
pub fn latest() -> Result<Version, String> {
    let project = REPOSITORY.strip_prefix("https://github.com/").unwrap_or(REPOSITORY);
    let path = format!("/repos/{}/releases/latest", project);
    let headers = "Accept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2022-11-28";
    let answer = net::get(API_HOST, &path, headers, 1 << 20, |_| true).map_err(|e| match e {
        net::Failure::Connection(why) => format!("cannot reach {}: {}", API_HOST, why),
        net::Failure::Status(status) => format!("{} answered with HTTP status {}", API_HOST, status),
        net::Failure::TooLarge => format!("{} sent more data than expected", API_HOST),
        net::Failure::Cancelled => "cancelled".to_string(),
    })?;
    let json = std::str::from_utf8(&answer.data).map_err(|_| format!("{} did not send text", API_HOST))?;
    tag_version(json)
}

/// The version in the tag of a release, as the GitHub API describes it (JSON).
fn tag_version(json: &str) -> Result<Version, String> {
    let mut p = Json::new(json, "the answer of GitHub");
    let mut tag = None;
    p.object(|p, key| {
        if key == "tag_name" {
            tag = p.opt_string()?;
            Ok(())
        } else {
            p.skip()
        }
    })?;
    let tag = tag.ok_or("the answer of GitHub has no version")?;
    parse(&tag).ok_or_else(|| format!("the latest release has an unexpected version: {}", tag))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse("v1.2.0"), Some((1, 2, 0)));
        assert_eq!(parse("1.10.3"), Some((1, 10, 3)));
        // Compared as numbers
        assert!(parse("1.10.0") > parse("1.9.9"));
        assert!(parse("2.0.0") > parse("1.99.99"));
        for bad in ["", "v", "1.2", "1.2.3.4", "1.2.3-rc.1", "v1.2.x", "1..2", " 1.2.3", "1.2.+3", "1.2.99999999999"] {
            assert_eq!(parse(bad), None, "{:?}", bad);
        }
        let page = release_page((1, 3, 0));
        assert!(page.starts_with("https://github.com/") && page.ends_with("/releases/tag/v1.3.0"), "{}", page);
    }

    #[test]
    fn tag_of_the_latest_release() {
        // tag_name among the other fields of the release, and in the ones nested in it
        let json = r#"{"url": "https://api.github.com/repos/a/b/releases/1", "author": {"login": "a", "tag_name": "v9.9.9"},
            "tag_name": "v1.3.0", "assets": [{"name": "x.zip", "tag_name": "v8.0.0"}], "body": "\"tag_name\": \"v7.0.0\""}"#;
        assert_eq!(tag_version(json), Ok((1, 3, 0)));
        for bad in [r#"{"message": "Not Found"}"#, r#"{"tag_name": "v1.3.0-rc.1"}"#, r#"{"tag_name": 130}"#, "[]", "{"] {
            assert!(tag_version(bad).is_err(), "{}", bad);
        }
    }

    #[test]
    fn once_a_day() {
        let day = 24 * 3600 * 10_000_000;
        let t = 134_000_000_000_000_000;
        assert!(due(0, t));
        assert!(!due(t, t + day - 1));
        assert!(due(t, t + day));
        // The clock went back
        assert!(due(t, t - 1));
    }

    #[test]
    #[ignore = "asks GitHub"]
    fn latest_release() {
        assert!(latest().unwrap() >= (1, 2, 0));
    }
}
