//! Deterministic credential and secret detector / inline redactor.

const TOKEN_PREFIXES: &[(&str, usize, &str)] = &[
    ("sk-proj-", 20, "openai_project_key"),
    ("sk-ant-", 20, "anthropic_api_key"),
    ("github_pat_", 24, "github_fine_grained_token"),
    ("ghp_", 24, "github_token"),
    ("gho_", 24, "github_oauth_token"),
    ("ghs_", 24, "github_server_token"),
    ("ghr_", 24, "github_refresh_token"),
    ("xoxb-", 20, "slack_bot_token"),
    ("xoxp-", 20, "slack_user_token"),
    ("AIza", 35, "google_api_key"),
    ("sk-", 24, "api_secret_key"),
];

const KV_KEYS: &[&str] = &[
    "api_key",
    "apikey",
    "api-key",
    "client_secret",
    "secret",
    "password",
    "passwd",
    "access_token",
    "auth_token",
    "token",
    "private_key",
];

const PLACEHOLDER_MARKERS: &[&str] = &[
    "example",
    "placeholder",
    "your_",
    "changeme",
    "redacted",
    "dummy",
    "sample",
    "fake",
    "test_key",
    "min_8_chars",
];

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
}

fn is_kv_value_char(b: u8) -> bool {
    b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b',' | b'}' | b']' | b';')
}

fn is_placeholder(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    PLACEHOLDER_MARKERS.iter().any(|m| lower.contains(m))
}

fn distinct_ascii(val: &str) -> usize {
    let mut seen = [false; 128];
    let mut count = 0usize;
    for b in val.bytes() {
        if b < 128 && !seen[usize::from(b)] {
            seen[usize::from(b)] = true;
            count += 1;
        }
    }
    count
}

fn has_high_entropy_value(val: &str) -> bool {
    if val.len() < 12 || is_placeholder(val) {
        return false;
    }
    let has_alpha = val.bytes().any(|b| b.is_ascii_alphabetic());
    let has_digit = val.bytes().any(|b| b.is_ascii_digit());
    let has_symbol = val.bytes().any(|b| b.is_ascii_punctuation());
    let has_upper = val.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = val.bytes().any(|b| b.is_ascii_lowercase());
    let distinct = distinct_ascii(val);
    let is_long_hex = val.len() >= 24 && val.bytes().all(|b| b.is_ascii_hexdigit()) && distinct >= 6;
    let is_mixed_secret = has_alpha && has_digit && distinct >= 6;
    let is_strong_passphrase = val.len() >= 14 && has_upper && has_lower && has_symbol && distinct >= 8;
    is_mixed_secret || is_long_hex || is_strong_passphrase
}

fn find_aws_key_span(text: &str) -> Option<(usize, usize, &'static str)> {
    let bytes = text.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    for i in 0..=bytes.len() - 20 {
        let slice = &bytes[i..i + 20];
        if (slice.starts_with(b"AKIA") || slice.starts_with(b"ASIA"))
            && slice[4..].iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let after_ok = i + 20 == bytes.len() || !bytes[i + 20].is_ascii_alphanumeric();
            if before_ok && after_ok {
                return Some((i, i + 20, "aws_access_key_id"));
            }
        }
    }
    None
}

fn find_prefixed_token_span(text: &str) -> Option<(usize, usize, &'static str)> {
    let bytes = text.as_bytes();
    for &(prefix, min_len, kind) in TOKEN_PREFIXES {
        let mut search_from = 0;
        while let Some(rel) = text[search_from..].find(prefix) {
            let start = search_from + rel;
            // Allow '_' before token prefix (e.g. ENV_sk-proj-...).
            let before_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
            if before_ok {
                let rest = &bytes[start..];
                let tok_len = rest.iter().take_while(|&&b| is_token_char(b)).count();
                if tok_len >= min_len {
                    return Some((start, start + tok_len, kind));
                }
            }
            search_from = start + prefix.len();
        }
    }
    None
}

fn find_bearer_token_span(text: &str) -> Option<(usize, usize, &'static str)> {
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    let mut search_from = 0;
    while let Some(rel) = lower[search_from..].find("bearer") {
        let kw_start = search_from + rel;
        let kw_end = kw_start + 6;
        let before_ok = kw_start == 0 || !bytes[kw_start - 1].is_ascii_alphanumeric();
        if before_ok && kw_end < bytes.len() && matches!(bytes[kw_end], b' ' | b'\t') {
            let mut tok_start = kw_end;
            while tok_start < bytes.len() && matches!(bytes[tok_start], b' ' | b'\t') {
                tok_start += 1;
            }
            let tok_len = bytes[tok_start..]
                .iter()
                .take_while(|&&b| is_token_char(b))
                .count();
            if let Ok(tok) = std::str::from_utf8(&bytes[tok_start..tok_start + tok_len])
                && has_high_entropy_value(tok)
            {
                return Some((tok_start, tok_start + tok_len, "bearer_token"));
            }
        }
        search_from = kw_end;
    }
    None
}

fn find_kv_secret_span(text: &str) -> Option<(usize, usize, &'static str)> {
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    for &key in KV_KEYS {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(key) {
            let key_start = search_from + rel;
            let key_end = key_start + key.len();
            // Allow '_' before key so env vars like OPENAI_API_KEY / DB_PASSWORD match.
            let before_ok = key_start == 0 || !bytes[key_start - 1].is_ascii_alphanumeric();
            let after_key_ok = key_end < bytes.len()
                && !bytes[key_end].is_ascii_alphanumeric()
                && bytes[key_end] != b'_';
            if before_ok && after_key_ok {
                let mut pos = key_end;
                while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'"' | b'\'') {
                    pos += 1;
                }
                if pos < bytes.len() && matches!(bytes[pos], b'=' | b':') {
                    pos += 1;
                    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'"' | b'\'') {
                        pos += 1;
                    }
                    let val_len = bytes[pos..]
                        .iter()
                        .take_while(|&&b| is_kv_value_char(b))
                        .count();
                    let val_end = pos + val_len;
                    if let Ok(val) = std::str::from_utf8(&bytes[pos..val_end])
                        && has_high_entropy_value(val)
                    {
                        return Some((pos, val_end, "credential_assignment"));
                    }
                }
            }
            search_from = key_end;
        }
    }
    None
}

fn find_pem_span(text: &str) -> Option<(usize, usize, &'static str)> {
    const BEGIN_PREFIX: &str = "-----BEGIN ";
    const END_PREFIX: &str = "-----END ";
    const KEY_SUFFIX: &str = "PRIVATE KEY-----";
    let mut search_from = 0;
    while let Some(rel_begin) = text[search_from..].find(BEGIN_PREFIX) {
        let start = search_from + rel_begin;
        let line_end = text[start..]
            .find(['\n', '\r'])
            .map_or(text.len(), |off| start + off);
        let header_line = &text[start..line_end];
        if let Some(close_rel) = header_line[BEGIN_PREFIX.len()..].find("-----") {
            let header_end = start + BEGIN_PREFIX.len() + close_rel + 5;
            let header = &text[start..header_end];
            if !header[BEGIN_PREFIX.len()..].contains(BEGIN_PREFIX) && header.ends_with(KEY_SUFFIX) {
                let body_start = header_end;
                let mut end = text.len();
                let mut end_search = body_start;
                while let Some(rel_end) = text[end_search..].find(END_PREFIX) {
                    let es = end_search + rel_end;
                    let eline_end = text[es..]
                        .find(['\n', '\r'])
                        .map_or(text.len(), |off| es + off);
                    let eline = &text[es..eline_end];
                    if let Some(c_rel) = eline[END_PREFIX.len()..].find("-----") {
                        let e_end = es + END_PREFIX.len() + c_rel + 5;
                        let footer = &text[es..e_end];
                        if !footer[END_PREFIX.len()..].contains(BEGIN_PREFIX)
                            && footer.ends_with(KEY_SUFFIX)
                        {
                            end = e_end;
                            break;
                        }
                    }
                    end_search = es + END_PREFIX.len();
                }
                return Some((start, end, "pem_private_key"));
            }
        }
        // Advance past only BEGIN_PREFIX so a following real private key header is never swallowed.
        search_from = start + BEGIN_PREFIX.len();
    }
    None
}

fn find_next_secret(text: &str) -> Option<(usize, usize, &'static str)> {
    find_pem_span(text)
        .or_else(|| find_prefixed_token_span(text))
        .or_else(|| find_aws_key_span(text))
        .or_else(|| find_bearer_token_span(text))
        .or_else(|| find_kv_secret_span(text))
}

/// Returns a short secret classification if `text` appears to contain a credential.
#[must_use]
pub fn contains_secret(text: &str) -> Option<&'static str> {
    find_next_secret(text).map(|(_, _, kind)| kind)
}

/// Redacts detected secret values inline while preserving surrounding prompt text.
#[must_use]
pub fn redact_secrets(text: &str) -> String {
    let mut out = text.to_owned();
    // Bounded loop prevents accidental infinite looping if a marker ever re-matched.
    for _ in 0..32 {
        let Some((start, end, kind)) = find_next_secret(&out) else {
            break;
        };
        let marker = format!("[REDACTED:{kind}]");
        out.replace_range(start..end, &marker);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_common_secret_formats() {
        assert_eq!(
            contains_secret("api_key=abc123def456ghi789"),
            Some("credential_assignment")
        );
        assert_eq!(
            contains_secret("{\"api_key\": \"abc123def456ghi789\"}"),
            Some("credential_assignment")
        );
        assert_eq!(
            contains_secret("OPENAI_API_KEY=abc123def456ghi789"),
            Some("credential_assignment")
        );
        assert_eq!(
            contains_secret("password=My!SuperSecretPass123"),
            Some("credential_assignment")
        );
        assert_eq!(
            contains_secret("secret=0123456789abcdef0123456789abcdef"),
            Some("credential_assignment")
        );
        assert_eq!(
            contains_secret("sk-proj-abcdefghijklmnopqrstuvwxyz123456"),
            Some("openai_project_key")
        );
        assert_eq!(
            contains_secret("ghp_abcdefghijklmnopqrstuvwxyz123456"),
            Some("github_token")
        );
        assert_eq!(contains_secret("AKIAIOSFODNN7EXAMPLE"), Some("aws_access_key_id"));
        assert_eq!(
            contains_secret("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"),
            Some("pem_private_key")
        );
        assert_eq!(
            contains_secret("Authorization: Bearer   eyJhbGciOiJIUzI1NiJ9.abcdef123456"),
            Some("bearer_token")
        );
    }

    #[test]
    fn ignores_normal_technical_text_and_placeholders() {
        assert_eq!(contains_secret("Keep edits minimal and run cargo test."), None);
        assert_eq!(contains_secret("token_budget=2048"), None);
        assert_eq!(contains_secret("N1: SHA-256 hash matches src/store.rs"), None);
        assert_eq!(contains_secret("password: required"), None);
        assert_eq!(contains_secret("token: example_val_1"), None);
        assert_eq!(contains_secret("api_key = \"test_key_12345\""), None);
        assert_eq!(contains_secret("password: min_8_chars_1"), None);
    }

    #[test]
    fn redacts_inline_without_destroying_surrounding_text() {
        let s = "Use DB_PASSWORD=My!SuperSecretPass123 to debug, then keep edits minimal.";
        let r = redact_secrets(s);
        assert!(r.contains("Use DB_PASSWORD="));
        assert!(r.contains("to debug, then keep edits minimal."));
        assert!(!r.contains("My!SuperSecretPass123"));
        assert!(r.contains("[REDACTED:credential_assignment]"));
        assert_eq!(contains_secret(&r), None);

        let b = "Auth: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef123456 and keep rules";
        let rb = redact_secrets(b);
        assert!(rb.contains("Auth: Bearer [REDACTED:bearer_token] and keep rules"));
        assert_eq!(contains_secret(&rb), None);

        let a = "aws AKIAIOSFODNN7EXAMPLE end";
        let ra = redact_secrets(a);
        assert_eq!(ra, "aws [REDACTED:aws_access_key_id] end");
        assert_eq!(contains_secret(&ra), None);

        let pem = "-----BEGIN CERTIFICATE-----\ncertdata\n-----END CERTIFICATE-----\n-----BEGIN RSA PRIVATE KEY-----\nkeydata\n-----END RSA PRIVATE KEY-----";
        let rpem = redact_secrets(pem);
        assert!(rpem.contains("-----BEGIN CERTIFICATE-----"));
        assert!(!rpem.contains("keydata"));
        assert!(rpem.contains("[REDACTED:pem_private_key]"));
        assert_eq!(contains_secret(&rpem), None);

        let unclosed = "-----BEGIN CERT\n-----BEGIN RSA PRIVATE KEY-----\nMIIEkeydata\n-----END RSA PRIVATE KEY-----";
        let runc = redact_secrets(unclosed);
        assert!(!runc.contains("MIIEkeydata"));
        assert!(runc.contains("[REDACTED:pem_private_key]"));
        assert_eq!(contains_secret(&runc), None);

        let same_line = "-----BEGIN foo -----BEGIN RSA PRIVATE KEY-----\nMIIEkey\n-----END RSA PRIVATE KEY-----";
        let rsl = redact_secrets(same_line);
        assert!(!rsl.contains("MIIEkey"));
        assert!(rsl.contains("[REDACTED:pem_private_key]"));
        assert_eq!(contains_secret(&rsl), None);

        let bad_end = "-----BEGIN RSA PRIVATE KEY-----\nMIIEkey\n-----END \n-----BEGIN EC PRIVATE KEY-----\nECkey\n-----END EC PRIVATE KEY-----";
        let rbe = redact_secrets(bad_end);
        assert!(!rbe.contains("MIIEkey"));
        assert!(!rbe.contains("ECkey"));
        assert_eq!(contains_secret(&rbe), None);
    }
}
