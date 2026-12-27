//! Removes secrets from text before it leaves the machine. Command lines
//! carry passwords, tokens and keys more often than they should
//! (`--password=…`, `https://user:pass@host`, `Authorization: Bearer …`),
//! and paths carry the Windows account name.
//!
//! Best effort, by shape: it cannot know every secret, so the consent text
//! says command lines are sent and offers to leave them out entirely.

const MASK: &str = "[redacted]";

/// Key names whose value is a secret, compared without `-`, `_`, `.` and
/// case, when the name contains one of these…
const SECRET_PARTS: [&str; 13] = [
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
    "accesskey",
    "privatekey",
    "credential",
    "auth",
    "cookie",
    "session",
    "connectionstring",
];
/// …or is exactly one of these.
const SECRET_NAMES: [&str; 6] = ["pass", "pw", "key", "sig", "sas", "p"];

/// Prefixes of well-known API keys and tokens.
const TOKEN_PREFIXES: [&str; 25] = [
    "sk-",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "glrt-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xapp-",
    "npm_",
    "pypi-",
    "hf_",
    "gsk_",
    "xai-",
    "tvly-",
    "pcsk_",
    "dapi",
    "sbp_",
];

fn is_secret_name(name: &str) -> bool {
    let key: String = name
        .chars()
        .filter(|c| !matches!(c, '-' | '_' | '.'))
        .flat_map(char::to_lowercase)
        .collect();
    !key.is_empty()
        && (SECRET_NAMES.contains(&key.as_str()) || SECRET_PARTS.iter().any(|p| key.contains(p)))
}

/// Characters of a `name` before `=`.
fn name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

/// Where a value after `=` ends inside one token.
fn value_end(c: char) -> bool {
    matches!(c, '&' | ';' | ',' | '"' | '\'')
}

/// What [`redact`] does, with the account name to hide given explicitly.
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    /// Replaced by `<user>` wherever it appears (3 characters or more).
    pub user_name: Option<String>,
}

impl Redactor {
    /// Hides the current Windows account (`%USERNAME%`) too.
    pub fn for_current_user() -> Self {
        Self {
            user_name: std::env::var("USERNAME").ok(),
        }
    }

    pub fn redact(&self, text: &str) -> String {
        self.hide_user(&redact_secrets(text))
    }

    fn hide_user(&self, text: &str) -> String {
        let mut text = user_profile_paths(text);
        if let Some(name) = self.user_name.as_deref().filter(|n| n.chars().count() >= 3) {
            text = replace_ignore_case(&text, name, "<user>");
        }
        text
    }
}

/// Masks secrets, tokens, URL credentials, and flag values without altering Windows paths or usernames.
pub fn redact_secrets(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut next = NextSecret::None;
    let mut rest = text;
    while !rest.is_empty() {
        let space = rest.len() - rest.trim_start().len();
        out.push_str(&rest[..space]);
        rest = &rest[space..];
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let token = &rest[..end];
        rest = &rest[end..];
        if token.is_empty() {
            continue;
        }
        if matches!(next, NextSecret::Token) && !token.starts_with('-') {
            next = NextSecret::None;
            write_secret_token(&mut out, token, &mut rest);
            continue;
        }
        let (masked, flag) = token_redacted(token);
        next = flag;
        out.push_str(&masked);
        if let NextSecret::Quoted(q) = next {
            if consume_quoted_span(&mut rest, q) {
                out.push(q);
            }
            next = NextSecret::None;
        }
    }
    out
}

/// `redact` with the current account hidden.
pub fn redact(text: &str) -> String {
    Redactor::for_current_user().redact(text)
}

fn find_unescaped_quote(text: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    for (idx, ch) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == quote {
            return Some(idx);
        }
    }
    None
}

fn ends_with_unescaped_quote(text: &str, quote: char) -> bool {
    let Some(prefix) = text.strip_suffix(quote) else {
        return false;
    };
    let trailing_slashes = prefix.bytes().rev().take_while(|&b| b == b'\\').count();
    trailing_slashes % 2 == 0
}

fn consume_quoted_span(rest: &mut &str, quote: char) -> bool {
    let line_end = rest.find(['\n', '\r']).unwrap_or(rest.len());
    if let Some(close_rel) = find_unescaped_quote(&rest[..line_end], quote) {
        *rest = &rest[close_rel + quote.len_utf8()..];
        true
    } else {
        *rest = &rest[line_end..];
        false
    }
}

fn write_secret_token(out: &mut String, token: &str, rest: &mut &str) {
    let Some(q) = token.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
        out.push_str(MASK);
        return;
    };
    if token.len() == 2 && token[1..].ends_with(q) {
        out.push_str(token);
        return;
    }
    if (token.len() > 2 && ends_with_unescaped_quote(&token[1..], q))
        || consume_quoted_span(rest, q)
    {
        out.push(q);
        out.push_str(MASK);
        out.push(q);
    } else {
        out.push(q);
        out.push_str(MASK);
    }
}

#[derive(Clone, Copy)]
enum NextSecret {
    None,
    Token,
    Quoted(char),
}

fn token_redacted(token: &str) -> (String, NextSecret) {
    let bare = token.trim_matches(|c| c == '"' || c == '\'');
    // A flag naming a secret, its value in the next token.
    let flag = bare.trim_start_matches(['-', '/']);
    if bare.len() != flag.len() && !flag.contains(['=', ':']) && is_secret_name(flag) {
        return (token.to_owned(), NextSecret::Token);
    }
    if bare.eq_ignore_ascii_case("bearer") || bare.eq_ignore_ascii_case("basic") {
        return (token.to_owned(), NextSecret::Token);
    }
    if looks_like_token(bare) {
        return (token.replacen(bare, MASK, 1), NextSecret::None);
    }
    let token = url_credentials(token);
    let (token, mut unclosed_quote) = assignments(&token);
    let (token, colon_quote) = colon_flag(&token);
    if unclosed_quote.is_none() {
        unclosed_quote = colon_quote;
    }
    let next = match unclosed_quote {
        Some(q) => NextSecret::Quoted(q),
        None => NextSecret::None,
    };
    (token, next)
}

/// `scheme://user:pass@host` without the user and password.
fn url_credentials(token: &str) -> String {
    let mut out = String::new();
    let mut rest = token;
    while let Some(at) = rest.find("://") {
        let start = at + 3;
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        if let Some(user_end) = rest[..authority_end].rfind('@') {
            out.push_str(MASK);
            rest = &rest[user_end..];
        }
    }
    out.push_str(rest);
    out
}

/// `name=value` pairs (also inside query strings) with secret names masked.
fn assignments(token: &str) -> (String, Option<char>) {
    let mut out = String::with_capacity(token.len());
    let chars: Vec<(usize, char)> = token.char_indices().collect();
    let mut i = 0;
    let mut copied = 0;
    let mut unclosed_quote = None;
    while i < chars.len() {
        let (pos, c) = chars[i];
        if c == '=' {
            let mut j = i;
            while j > 0 && name_char(chars[j - 1].1) {
                j -= 1;
            }
            let name = &token[chars[j].0.min(pos)..pos];
            if is_secret_name(name.trim_start_matches(['-', '/'])) {
                // A quoted value (`name="v"`) runs to its closing quote.
                let quote = chars
                    .get(i + 1)
                    .map(|c| c.1)
                    .filter(|c| matches!(c, '"' | '\''));
                let start = i + 1 + usize::from(quote.is_some());
                let mut k = start;
                let mut escaped = false;
                while k < chars.len() {
                    let ch = chars[k].1;
                    if quote.is_some() && escaped {
                        escaped = false;
                        k += 1;
                        continue;
                    }
                    if quote.is_some() && ch == '\\' {
                        escaped = true;
                        k += 1;
                        continue;
                    }
                    if quote.map_or(value_end(ch), |q| ch == q) {
                        break;
                    }
                    k += 1;
                }
                if k > start || (quote.is_some() && k == chars.len()) {
                    let value_at = chars.get(start).map_or(token.len(), |c| c.0);
                    out.push_str(&token[copied..value_at]);
                    out.push_str(MASK);
                    copied = chars.get(k).map_or(token.len(), |c| c.0);
                    if quote.is_some() && k == chars.len() {
                        unclosed_quote = quote;
                    }
                    i = k;
                    continue;
                }
            }
        }
        i += 1;
    }
    out.push_str(&token[copied..]);
    (out, unclosed_quote)
}

fn colon_flag(token: &str) -> (String, Option<char>) {
    let prefix_len = if token.starts_with("--") {
        2
    } else if token.starts_with(['/', '-']) {
        1
    } else {
        return (token.to_owned(), None);
    };
    let (prefix, rest) = token.split_at(prefix_len);
    match rest.split_once(':') {
        Some((name, value)) if !value.is_empty() && is_secret_name(name) => {
            if let Some(q) = value.chars().next().filter(|c| matches!(c, '"' | '\'')) {
                let inner = &value[1..];
                if !inner.is_empty() && ends_with_unescaped_quote(inner, q) && value.len() > 2 {
                    (format!("{prefix}{name}:{q}{MASK}{q}"), None)
                } else if value.len() == 2 && inner == q.to_string() {
                    (token.to_owned(), None)
                } else {
                    (format!("{prefix}{name}:{q}{MASK}"), Some(q))
                }
            } else {
                (format!("{prefix}{name}:{MASK}"), None)
            }
        }
        _ => (token.to_owned(), None),
    }
}

fn looks_like_token(s: &str) -> bool {
    let s = s.trim_end_matches([',', ';', ')']);
    if TOKEN_PREFIXES
        .iter()
        .any(|p| s.starts_with(p) && s.len() >= p.len() + 12)
    {
        return true;
    }
    if let Some((bot_id, secret)) = s.split_once(':')
        && (8..=12).contains(&bot_id.len())
        && bot_id.bytes().all(|b| b.is_ascii_digit())
        && secret.len() >= 30
        && secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return true;
    }
    let upper_alnum = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    };
    if (s.starts_with("AKIA") || s.starts_with("ASIA")) && s.len() == 20 && upper_alnum(s) {
        return true;
    }
    if s.starts_with("AIza") && s.len() >= 35 {
        return true;
    }
    if s.starts_with("eyJ") && s.matches('.').count() == 2 && s.len() >= 30 {
        return true;
    }
    // Long opaque blobs: letters and digits mixed, no path or name shape.
    s.len() >= 40
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'))
        && s.bytes().any(|b| b.is_ascii_digit())
        && s.bytes().any(|b| b.is_ascii_alphabetic())
        && !s.starts_with('-')
        && !s.starts_with('/')
        && !is_guid(s)
}

fn is_guid(s: &str) -> bool {
    let parts: Vec<&str> = s.trim_matches(['{', '}']).split('-').collect();
    parts.len() == 5
        && parts
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(p, n)| p.len() == n && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn user_profile_paths(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut from = 0;
    while let Some((rel, _sep)) = [("\\users\\", b'\\'), ("/users/", b'/')]
        .into_iter()
        .filter_map(|(needle, sep)| lower[from..].find(needle).map(|pos| (pos, sep)))
        .min_by_key(|(pos, _)| *pos)
    {
        let start = from + rel + "\\users\\".len();
        let end = lower[start..]
            .find(['\\', '/', '"', '\'', ' ', '\n'])
            .map_or(lower.len(), |e| start + e);
        let name = &lower[start..end];
        let keep = name.is_empty()
            || matches!(
                name,
                "public" | "default" | "all users" | "default user" | "<user>"
            );
        if !keep && end < lower.len() && matches!(text.as_bytes()[end], b'\\' | b'/') {
            out.push_str(&text[copied..start]);
            out.push_str("<user>");
            copied = end;
        }
        from = end.max(start);
    }
    out.push_str(&text[copied..]);
    out
}

fn replace_ignore_case(text: &str, needle: &str, with: &str) -> String {
    let needle_lower = needle.to_lowercase();
    if needle_lower.is_empty() {
        return text.to_owned();
    }
    let mut lower = String::with_capacity(text.len());
    let mut map: Vec<(usize, usize)> = Vec::with_capacity(text.len() + 1);
    for (orig_pos, ch) in text.char_indices() {
        map.push((lower.len(), orig_pos));
        for lc in ch.to_lowercase() {
            lower.push(lc);
        }
    }
    map.push((lower.len(), text.len()));

    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    for (l_start, _) in lower.match_indices(&needle_lower) {
        let l_end = l_start + needle_lower.len();
        let (Ok(i_start), Ok(i_end)) = (
            map.binary_search_by_key(&l_start, |&(l, _)| l),
            map.binary_search_by_key(&l_end, |&(l, _)| l),
        ) else {
            continue;
        };
        let orig_start = map[i_start].1;
        let orig_end = map[i_end].1;
        if orig_start < copied {
            continue;
        }
        out.push_str(&text[copied..orig_start]);
        out.push_str(with);
        copied = orig_end;
    }
    out.push_str(&text[copied..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(text: &str) -> String {
        Redactor {
            user_name: Some("ersin".into()),
        }
        .redact(text)
    }

    #[test]
    fn masks_secret_assignments_and_flags() {
        assert_eq!(
            r("app.exe --password=hunter2 --port=80"),
            "app.exe --password=[redacted] --port=80"
        );
        assert_eq!(
            r("app.exe --api-key abc123 -v"),
            "app.exe --api-key [redacted] -v"
        );
        assert_eq!(r("tool /pwd:s3cret /quiet"), "tool /pwd:[redacted] /quiet");
        assert_eq!(r("x \"--token=abc def\""), "x \"--token=[redacted] def\"");
        assert_eq!(
            r("curl -H Authorization: Bearer abc.def.ghi"),
            "curl -H Authorization: Bearer [redacted]"
        );
        // A flag followed by another flag has no value to hide.
        assert_eq!(r("svc --password --verbose"), "svc --password --verbose");
        assert_eq!(
            r("svc --password:s3cret -p:sec2"),
            "svc --password:[redacted] -p:[redacted]"
        );
        assert_eq!(
            r("svc --password \"my secret pass\" --port=80"),
            "svc --password \"[redacted]\" --port=80"
        );
        assert_eq!(
            r("svc --password=\"my secret pass\" --port=80"),
            "svc --password=\"[redacted]\" --port=80"
        );
        assert_eq!(
            r("svc --password=\" hunter2\" --port=80"),
            "svc --password=\"[redacted]\" --port=80"
        );
        assert_eq!(
            r("svc --password \"my \\\"secret\\\" pass\" --port=80"),
            "svc --password \"[redacted]\" --port=80"
        );
        assert_eq!(
            r("svc /password:\"my secret pass\" --port=80"),
            "svc /password:\"[redacted]\" --port=80"
        );
        assert_eq!(
            r("svc --password \"unclosed secret"),
            "svc --password \"[redacted]"
        );
        assert_eq!(
            redact_secrets(r"C:\Users\Tim\app.exe create_time 123 --password=hunter2"),
            r"C:\Users\Tim\app.exe create_time 123 --password=[redacted]"
        );
    }

    #[test]
    fn masks_quoted_assignment_values() {
        assert_eq!(
            r("app.exe --password=\"hunter2\" --port=80"),
            "app.exe --password=\"[redacted]\" --port=80"
        );
        assert_eq!(
            r("db Server=x;Password='p;4ss';Database=d"),
            "db Server=x;Password='[redacted]';Database=d"
        );
        assert_eq!(r("app --token=\"\" -v"), "app --token=\"\" -v");
    }

    #[test]
    fn masks_url_credentials_and_query_secrets() {
        assert_eq!(
            r("git fetch https://bob:pa55@example.com/repo.git"),
            "git fetch https://[redacted]@example.com/repo.git"
        );
        assert_eq!(
            r("open https://h.example/cb?code=1&access_token=xyz&state=2"),
            "open https://h.example/cb?code=1&access_token=[redacted]&state=2"
        );
        assert_eq!(
            r("db Server=x;User Id=sa;Password=p4ss;Database=d"),
            "db Server=x;User Id=sa;Password=[redacted];Database=d"
        );
    }

    #[test]
    fn masks_well_known_tokens_and_long_blobs() {
        for prefix in ["sk-ant-", "sk-proj-", "sk-or-"] {
            assert_eq!(r(&format!("{prefix}abcdefghijkl")), MASK);
        }
        let key = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz";
        assert_eq!(r(&format!("run {key}")), "run [redacted]");
        assert_eq!(r("AKIAIOSFODNN7EXAMPLE"), "[redacted]");
        assert_eq!(r("ghp_abcdefghijklmnopqrstuvwxyz0123456789"), "[redacted]");
        assert_eq!(
            r("tg 123456789:AAH0abcdefghijklmnopqrstuvwxyz_1234"),
            "tg [redacted]"
        );
        assert_eq!(
            r("groq gsk_abcdefghijklmnopqrstuvwxyz0123456"),
            "groq [redacted]"
        );
        let blob = "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MGFiY2RlZmdoaWprbG1ub3A=";
        assert_eq!(r(&format!("x {blob}")), "x [redacted]");
        // GUIDs, paths and ordinary flags stay readable.
        let guid = "{8A7B1C2D-1111-2222-3333-444455556666}";
        assert_eq!(r(guid), guid);
        let chrome = r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --type=renderer --field-trial-handle=1234,i,5678"#;
        assert_eq!(r(chrome), chrome);
        assert_eq!(
            r("svchost.exe -k netsvcs -p -s Schedule"),
            "svchost.exe -k netsvcs -p -s Schedule"
        );
    }

    #[test]
    fn hides_the_account_name() {
        assert_eq!(
            r(r"C:\Users\Ersin\AppData\Local\app.exe"),
            r"C:\Users\<user>\AppData\Local\app.exe"
        );
        assert_eq!(
            r("C:/Users/Alice/AppData/Local/app.exe and /Users/Public/y.exe"),
            "C:/Users/<user>/AppData/Local/app.exe and /Users/Public/y.exe"
        );
        assert_eq!(
            r(r"C:\Users\Bo/AppData/Local/app.exe"),
            r"C:\Users\<user>/AppData/Local/app.exe"
        );
        assert_eq!(
            r(r"C:\Users\someone\x.exe and C:\Users\Public\y.exe"),
            r"C:\Users\<user>\x.exe and C:\Users\Public\y.exe"
        );
        assert_eq!(r(r"user: DESKTOP\ERSIN"), r"user: DESKTOP\<user>");
        // Short names are not replaced everywhere (too many false hits).
        let short = Redactor {
            user_name: Some("al".into()),
        };
        assert_eq!(short.redact("alpha"), "alpha");
    }

    #[test]
    fn keeps_whitespace_and_lines() {
        let text = "line one\n  indented --secret=x\n\nend";
        assert_eq!(r(text), "line one\n  indented --secret=[redacted]\n\nend");
    }

    #[test]
    fn hides_the_account_name_when_unicode_changes_byte_length() {
        assert_eq!(
            r(r"user: DESKTOP\ERSIN running İstanbul"),
            r"user: DESKTOP\<user> running İstanbul"
        );
        assert_eq!(r("K ERSIN ẞ ersin"), "K <user> ẞ <user>");
    }
}
