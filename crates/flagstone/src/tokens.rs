//! Random tokens and their hashes. Flagstone stores only the SHA-256 of a token, never the token.
//! Each kind has its own prefix so a leaked token says what it is:
//! `fss_` session, `fsk_` API key, `fsl_` share link, `fsc_` one-time sign-in code, `fsa_` an
//! account's emailed link or invite.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const SESSION: &str = "fss";
pub const API_KEY: &str = "fsk";
pub const SHARE: &str = "fsl";
pub const CODE: &str = "fsc";
pub const ACCOUNT: &str = "fsa";

pub fn new(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("the OS random source failed");
    format!("{prefix}_{}", URL_SAFE_NO_PAD.encode(bytes))
}

pub fn hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

/// The first characters of a token, safe to show and log.
pub fn shown(token: &str) -> String {
    token.chars().take(10).collect()
}

/// PKCE S256: base64url(sha256(verifier)).
pub fn s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Whether a PKCE verifier matches a challenge, in constant time.
pub fn verifier_matches(verifier: &str, challenge: &str) -> bool {
    let ok_len = (43..=128).contains(&verifier.len());
    let ok_chars = verifier
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"-._~".contains(&c));
    ok_len && ok_chars && bool::from(s256(verifier).as_bytes().ct_eq(challenge.as_bytes()))
}

/// A PKCE challenge as `S256` makes them: 43 characters of base64url.
pub fn valid_challenge(challenge: &str) -> bool {
    challenge.len() == 43
        && challenge
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_round_trip() {
        // RFC 7636 appendix B.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            s256(verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert!(verifier_matches(
            verifier,
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
        assert!(!verifier_matches("short", &s256("short")));
        assert!(valid_challenge(&s256(verifier)));
    }

    #[test]
    fn tokens_are_prefixed_and_distinct() {
        let a = new(SESSION);
        assert!(a.starts_with("fss_") && a.len() == 4 + 43);
        assert_ne!(a, new(SESSION));
        assert_eq!(hash(&a), hash(&a));
    }
}
