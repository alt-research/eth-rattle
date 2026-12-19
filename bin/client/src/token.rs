// The tokens by which the consensus layer shows that it knows the secret that
// it shares with this node: JSON Web Tokens with HMAC-SHA256.

use hashes::hmac_sha256;
use json::Json;

/// How many seconds a token may be off the clock.
const MOST_SECONDS: u64 = 60;

fn sextet(byte: u8) -> Option<u32> {
    let value = match byte {
        b'A'..=b'Z' => byte - b'A',
        b'a'..=b'z' => byte - b'a' + 26,
        b'0'..=b'9' => byte - b'0' + 52,
        b'-' => 62,
        b'_' => 63,
        _ => return None,
    };
    Some(value as u32)
}

/// Reads the kind of base 64 that fits into URLs, without padding.
fn from_base64(text: &[u8]) -> Option<Vec<u8>> {
    if text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 4 * 3 + 2);
    let mut bits = 0u32;
    let mut count = 0;
    for byte in text {
        bits = (bits & 0xff) << 6 | sextet(*byte)?;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    Some(out)
}

/// Compares without telling by its time where the difference is.
fn is_same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut difference = 0;
    let mut i = 0;
    while i < a.len() {
        difference |= a[i] ^ b[i];
        i += 1;
    }
    difference == 0
}

fn part(text: &[u8]) -> Option<Json> {
    json::parse(&from_base64(text)?).ok()
}

/// Whether a token is signed with the secret and is for this time, in seconds.
pub fn is_valid(token: &str, secret: &[u8], now: u64) -> bool {
    check(token.as_bytes(), secret, now).unwrap_or(false)
}

fn check(token: &[u8], secret: &[u8], now: u64) -> Option<bool> {
    let mut dots = Vec::new();
    let mut i = 0;
    while i < token.len() {
        if token[i] == b'.' {
            dots.push(i);
        }
        i += 1;
    }
    if dots.len() != 2 {
        return None;
    }
    let signature = from_base64(&token[dots[1] + 1..])?;
    if !is_same(&signature, &hmac_sha256(secret, &token[..dots[1]])) {
        return Some(false);
    }
    let header = part(&token[..dots[0]])?;
    if header.get("alg")?.text()? != "HS256" {
        return Some(false);
    }
    let claims = part(&token[dots[0] + 1..dots[1]])?;
    let issued: u64 = match claims.get("iat")? {
        Json::Number(digits) => digits.parse().ok()?,
        _ => return None,
    };
    let distance = if issued > now {
        issued - now
    } else {
        now - issued
    };
    Some(distance <= MOST_SECONDS)
}

#[cfg(test)]
mod tests {
    use super::{from_base64, is_valid};

    /// Made with Python's `hmac` and `base64`.
    const TOKEN: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE3MDAwMDAwMDB9.q7vdxvYJozZ6UoScEnMgFSivYb-nzMGBXN-k-GD5t_8";
    const UNSIGNED: &str = "eyJhbGciOiJub25lIn0.eyJpYXQiOjE3MDAwMDAwMDB9.";

    #[test]
    fn tokens() {
        let secret = [7u8; 32];
        assert!(is_valid(TOKEN, &secret, 1_700_000_000));
        assert!(is_valid(TOKEN, &secret, 1_700_000_060));
        assert!(is_valid(TOKEN, &secret, 1_699_999_940));
        assert!(!is_valid(TOKEN, &secret, 1_700_000_061));
        assert!(!is_valid(TOKEN, &secret, 1_699_999_939));
        assert!(!is_valid(TOKEN, &[8; 32], 1_700_000_000));
        assert!(!is_valid(UNSIGNED, &secret, 1_700_000_000));
        assert!(!is_valid("", &secret, 1_700_000_000));
        assert!(!is_valid("a.b.c", &secret, 1_700_000_000));
        // Any other last byte.
        let changed = format!("{}A", &TOKEN[..TOKEN.len() - 1]);
        assert!(!is_valid(&changed, &secret, 1_700_000_000));
    }

    #[test]
    fn base64() {
        assert_eq!(from_base64(b""), Some(Vec::new()));
        assert_eq!(from_base64(b"-_8"), Some(vec![0xfb, 0xff]));
        assert_eq!(from_base64(b"aGk"), Some(b"hi".to_vec()));
        assert_eq!(from_base64(b"a"), None);
        assert_eq!(from_base64(b"a+b/"), None);
    }
}
