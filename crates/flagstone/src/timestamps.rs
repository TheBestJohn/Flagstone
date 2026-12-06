//! Wire conversions stay here; public timestamps are Jiff timestamps.
use jiff::Timestamp;

/// SQLx's `try_from` hook needs a local carrier for nullable timestamps.
#[derive(sqlx::Type)]
#[sqlx(transparent)]
pub(crate) struct NullableTimestamp(Option<jiff_sqlx::Timestamp>);

impl From<NullableTimestamp> for Option<Timestamp> {
    fn from(value: NullableTimestamp) -> Self {
        value.0.map(jiff_sqlx::Timestamp::to_jiff)
    }
}

pub(crate) fn parse_duration(value: &str) -> Result<std::time::Duration, String> {
    // Expiry and rate-limit periods are elapsed time: a day is exactly 24 hours.
    // Months and years need a calendar reference and are deliberately rejected.
    let span: jiff::Span = value.parse().map_err(|e: jiff::Error| e.to_string())?;
    let duration = span
        .to_duration(jiff::SpanRelativeTo::days_are_24_hours())
        .map_err(|e| e.to_string())?;
    std::time::Duration::try_from(duration).map_err(|e| e.to_string())
}

pub(crate) mod duration {
    use serde::{Deserialize, Deserializer, de::Error};
    use std::time::Duration;

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Duration, D::Error> {
        super::parse_duration(&String::deserialize(de)?).map_err(D::Error::custom)
    }

    pub mod optional {
        use super::*;
        pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Option<Duration>, D::Error> {
            Option::<String>::deserialize(de)?
                .map(|value| super::super::parse_duration(&value).map_err(D::Error::custom))
                .transpose()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Duration;

    #[test]
    fn configured_fixed_durations_keep_their_meaning() {
        for (input, seconds) in [
            ("12h", 43200),
            ("7d", 604800),
            ("90d", 7776000),
            ("2w", 1209600),
            ("1h 30m", 5400),
        ] {
            assert_eq!(
                parse_duration(input).unwrap(),
                Duration::from_secs(seconds),
                "{input}"
            );
        }
        assert_eq!(parse_duration("250ms").unwrap(), Duration::from_millis(250));
        for bad in [
            "-1h",
            "1month",
            "1year",
            "nonsense",
            "999999999999999999999999999999999d",
        ] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn timestamp_json_is_rfc3339_and_grants_allow_missing_expiry() {
        let at: Timestamp = "2026-12-05T08:30:00.123456+02:00".parse().unwrap();
        let wire = serde_json::to_value(at).unwrap();
        assert_eq!(wire, json!("2026-12-05T06:30:00.123456Z"));
        assert_eq!(serde_json::from_value::<Timestamp>(wire).unwrap(), at);
        for extra in [
            json!({}),
            json!({"expires_at": null}),
            json!({"expires_at": "2026-12-05T08:30:00+02:00"}),
        ] {
            let mut grant = json!({"subject": "user:a@example.com", "role": "viewer"});
            grant
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let _: crate::sharing::NewGrant = serde_json::from_value(grant).unwrap();
        }
    }

    #[test]
    fn optional_duration_configuration_accepts_missing_null_and_values() {
        for value in [
            serde_json::json!({}),
            serde_json::json!({"keys_need_sign_in": null}),
        ] {
            let auth: crate::config::Auth = serde_json::from_value(value).unwrap();
            assert!(auth.keys_need_sign_in.is_none());
            assert_eq!(auth.session_ttl, Duration::from_secs(12 * 3600));
        }
        let auth: crate::config::Auth = serde_json::from_value(serde_json::json!({
            "keys_need_sign_in": "7d", "session_ttl": "1h 30m"
        }))
        .unwrap();
        assert_eq!(auth.keys_need_sign_in, Some(Duration::from_secs(7 * 86400)));
        assert_eq!(auth.session_ttl, Duration::from_secs(5400));
    }

    #[test]
    fn expiry_out_of_range_returns_an_error_without_panicking() {
        assert!(crate::sharing::expiry(None, Some("9223372036854775807s")).is_err());
    }
}
