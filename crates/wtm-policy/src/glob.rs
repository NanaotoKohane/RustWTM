/// Case-insensitive wildcard match supporting `*` (any run) and `?` (one char).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    // Image names and paths are nearly always ASCII: compare the bytes in
    // place instead of lowercasing both sides into new buffers on every call.
    if pattern.is_ascii() && text.is_ascii() {
        return wildcard(pattern.as_bytes(), text.as_bytes(), b'*', b'?', |a, b| {
            a.eq_ignore_ascii_case(&b)
        });
    }
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    wildcard(&p, &t, '*', '?', |a, b| a == b)
}

/// Whether `text` contains `pattern`, ignoring case.
pub(crate) fn contains_ignore_case(text: &str, pattern: &str) -> bool {
    if text.is_ascii() && pattern.is_ascii() {
        let (t, p) = (text.as_bytes(), pattern.as_bytes());
        return p.is_empty() || t.windows(p.len()).any(|w| w.eq_ignore_ascii_case(p));
    }
    text.to_lowercase().contains(&pattern.to_lowercase())
}

/// Whether `name.to_lowercase() == lower`, where `lower` is already
/// lowercased; ASCII names are compared without allocating.
pub(crate) fn eq_lowercase(name: &str, lower: &str) -> bool {
    if name.is_ascii() {
        name.eq_ignore_ascii_case(lower)
    } else {
        name.to_lowercase() == lower
    }
}

fn contains_ascii_lower(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.len() < needle_lower.len() {
        return false;
    }
    let first = needle_lower[0];
    let last = needle_lower[needle_lower.len() - 1];
    let n = needle_lower.len();
    let limit = haystack.len() - n;
    for i in 0..=limit {
        if haystack[i].to_ascii_lowercase() == first
            && haystack[i + n - 1].to_ascii_lowercase() == last
            && haystack[i..i + n]
                .iter()
                .zip(needle_lower)
                .all(|(&a, &b)| a.to_ascii_lowercase() == b)
        {
            return true;
        }
    }
    false
}

fn collapse_stars(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut prev_star = false;
    for &b in bytes {
        let lower = b.to_ascii_lowercase();
        if lower == b'*' {
            if !prev_star {
                out.push(b'*');
                prev_star = true;
            }
        } else {
            out.push(lower);
            prev_star = false;
        }
    }
    out
}

#[derive(Debug, Clone)]
enum GlobKind {
    Any,
    Exact(Vec<u8>),
    Prefix(Vec<u8>),
    Suffix(Vec<u8>),
    Contains(Vec<u8>),
    PrefixSuffix {
        prefix: Vec<u8>,
        suffix: Vec<u8>,
    },
    Wildcard {
        lower: Vec<u8>,
        min_len: usize,
        prefix: Vec<u8>,
        suffix: Vec<u8>,
    },
    Unicode(Vec<char>),
}

/// Pre-classified wildcard matcher that avoids repeated parsing and lowercasing.
#[derive(Debug, Clone)]
pub(crate) struct CompiledGlob {
    raw: String,
    kind: GlobKind,
}

impl CompiledGlob {
    pub(crate) fn new(pattern: &str) -> Self {
        let kind = if !pattern.is_ascii() {
            GlobKind::Unicode(pattern.to_lowercase().chars().collect())
        } else {
            let collapsed = collapse_stars(pattern.as_bytes());
            if collapsed == *b"*" {
                GlobKind::Any
            } else if !collapsed.contains(&b'*') && !collapsed.contains(&b'?') {
                GlobKind::Exact(collapsed)
            } else if !collapsed.contains(&b'?') {
                let first_star = collapsed.iter().position(|&b| b == b'*');
                let last_star = collapsed.iter().rposition(|&b| b == b'*');
                match (first_star, last_star) {
                    (Some(0), Some(end)) if end == collapsed.len() - 1 && collapsed.len() > 2 => {
                        let inner = &collapsed[1..end];
                        if inner.contains(&b'*') {
                            Self::general_wildcard(collapsed)
                        } else {
                            GlobKind::Contains(inner.to_vec())
                        }
                    }
                    (Some(pos), Some(end)) if pos == end && end == collapsed.len() - 1 => {
                        GlobKind::Prefix(collapsed[..pos].to_vec())
                    }
                    (Some(0), Some(0)) => GlobKind::Suffix(collapsed[1..].to_vec()),
                    (Some(pos), Some(end)) if pos == end => GlobKind::PrefixSuffix {
                        prefix: collapsed[..pos].to_vec(),
                        suffix: collapsed[pos + 1..].to_vec(),
                    },
                    _ => Self::general_wildcard(collapsed),
                }
            } else {
                Self::general_wildcard(collapsed)
            }
        };
        Self {
            raw: pattern.to_owned(),
            kind,
        }
    }

    fn general_wildcard(lower: Vec<u8>) -> GlobKind {
        let min_len = lower.iter().filter(|&&b| b != b'*').count();
        let prefix: Vec<u8> = lower
            .iter()
            .take_while(|&&b| b != b'*' && b != b'?')
            .copied()
            .collect();
        let suffix: Vec<u8> = lower
            .iter()
            .rev()
            .take_while(|&&b| b != b'*' && b != b'?')
            .copied()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        GlobKind::Wildcard {
            lower,
            min_len,
            prefix,
            suffix,
        }
    }

    pub(crate) fn exact_ascii_lower(&self) -> Option<&str> {
        match &self.kind {
            GlobKind::Exact(bytes) => std::str::from_utf8(bytes).ok(),
            _ => None,
        }
    }

    pub(crate) fn matches(&self, text: &str) -> bool {
        if !text.is_ascii() {
            return match &self.kind {
                GlobKind::Unicode(p) => {
                    let t: Vec<char> = text.to_lowercase().chars().collect();
                    wildcard(p, &t, '*', '?', |a, b| a == b)
                }
                _ => glob_match(&self.raw, text),
            };
        }
        let t = text.as_bytes();
        match &self.kind {
            GlobKind::Any => true,
            GlobKind::Exact(lit) => {
                t.len() == lit.len()
                    && t.iter()
                        .zip(lit)
                        .all(|(&a, &b)| a.to_ascii_lowercase() == b)
            }
            GlobKind::Prefix(pre) => {
                t.len() >= pre.len()
                    && t[..pre.len()]
                        .iter()
                        .zip(pre)
                        .all(|(&a, &b)| a.to_ascii_lowercase() == b)
            }
            GlobKind::Suffix(suf) => {
                t.len() >= suf.len()
                    && t[t.len() - suf.len()..]
                        .iter()
                        .zip(suf)
                        .all(|(&a, &b)| a.to_ascii_lowercase() == b)
            }
            GlobKind::Contains(sub) => contains_ascii_lower(t, sub),
            GlobKind::PrefixSuffix { prefix, suffix } => {
                t.len() >= prefix.len() + suffix.len()
                    && t[..prefix.len()]
                        .iter()
                        .zip(prefix)
                        .all(|(&a, &b)| a.to_ascii_lowercase() == b)
                    && t[t.len() - suffix.len()..]
                        .iter()
                        .zip(suffix)
                        .all(|(&a, &b)| a.to_ascii_lowercase() == b)
            }
            GlobKind::Wildcard {
                lower,
                min_len,
                prefix,
                suffix,
            } => {
                if t.len() < *min_len {
                    return false;
                }
                if !prefix.is_empty()
                    && !t[..prefix.len()]
                        .iter()
                        .zip(prefix)
                        .all(|(&a, &b)| a.to_ascii_lowercase() == b)
                {
                    return false;
                }
                if !suffix.is_empty()
                    && !t[t.len() - suffix.len()..]
                        .iter()
                        .zip(suffix)
                        .all(|(&a, &b)| a.to_ascii_lowercase() == b)
                {
                    return false;
                }
                wildcard(lower, t, b'*', b'?', |a, b| a == b.to_ascii_lowercase())
            }
            GlobKind::Unicode(p) => {
                let t_chars: Vec<char> = text.to_lowercase().chars().collect();
                wildcard(p, &t_chars, '*', '?', |a, b| a == b)
            }
        }
    }
}

#[derive(Debug, Clone)]
enum TextKind {
    Glob(CompiledGlob),
    ContainsAscii(String),
    ContainsUnicode(String),
}

/// Pre-compiled command-line matcher matching `crate::text_matches`.
#[derive(Debug, Clone)]
pub(crate) struct CompiledText {
    kind: TextKind,
}

impl CompiledText {
    pub(crate) fn new(pattern: &str) -> Self {
        let kind = if pattern.contains(['*', '?']) {
            TextKind::Glob(CompiledGlob::new(pattern))
        } else if pattern.is_ascii() {
            TextKind::ContainsAscii(pattern.to_ascii_lowercase())
        } else {
            TextKind::ContainsUnicode(pattern.to_lowercase())
        };
        Self { kind }
    }

    pub(crate) fn matches(&self, text: &str) -> bool {
        match &self.kind {
            TextKind::Glob(glob) => glob.matches(text),
            TextKind::ContainsAscii(needle) => {
                if text.is_ascii() {
                    contains_ascii_lower(text.as_bytes(), needle.as_bytes())
                } else {
                    text.to_lowercase().contains(needle.as_str())
                }
            }
            TextKind::ContainsUnicode(needle_lower) => text.to_lowercase().contains(needle_lower),
        }
    }
}

fn wildcard<T: Copy + PartialEq>(
    p: &[T],
    t: &[T],
    any: T,
    one: T,
    eq: impl Fn(T, T) -> bool,
) -> bool {
    let (mut pi, mut ti) = (0, 0);
    // Position of the last `*` and the text index it is currently matched up to.
    let mut star: Option<(usize, usize)> = None;

    while ti < t.len() {
        if pi < p.len() && p[pi] == any {
            star = Some((pi, ti));
            pi += 1;
        } else if pi < p.len() && (p[pi] == one || eq(p[pi], t[ti])) {
            pi += 1;
            ti += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == any)
}

#[cfg(test)]
mod tests {
    use super::{CompiledGlob, CompiledText, contains_ignore_case, glob_match, wildcard};

    #[test]
    fn wildcards() {
        assert!(glob_match("chrome.exe", "Chrome.EXE"));
        assert!(glob_match("*.exe", "a.exe"));
        assert!(glob_match("xmrig*", "xmrig-6.21.exe"));
        assert!(glob_match("c:\\games\\*\\*.exe", "C:\\Games\\Foo\\bar.exe"));
        assert!(glob_match("a?c", "abc"));
        assert!(glob_match("*", ""));
        assert!(!glob_match("a?c", "ac"));
        assert!(!glob_match("*.exe", "a.dll"));
        assert!(!glob_match("chrome.exe", "chrome.exe.bak"));
        assert!(!glob_match("ab*bc", "abc"));
        assert!(!CompiledGlob::new("ab*bc").matches("abc"));
        assert!(CompiledGlob::new("ab*bc").matches("abbc"));
    }

    #[test]
    fn star_in_the_input_does_not_consume_the_patterns_wildcard() {
        for (pattern, text) in [
            ("*vitest*", "node vitest"),
            ("*vitest*", "* node vitest"),
            ("*?", "*"),
            ("*a", "**ba"),
            ("*çay*", "* ÇAY"),
            ("node *vitest*", "node * test vitest"),
        ] {
            assert!(glob_match(pattern, text), "{pattern:?} vs {text:?}");
        }
        assert!(!glob_match("*vitest*", "* node test"));
    }

    /// The matcher before the ASCII fast path: lowercase both, then compare.
    fn reference(pattern: &str, text: &str) -> bool {
        let p: Vec<char> = pattern.to_lowercase().chars().collect();
        let t: Vec<char> = text.to_lowercase().chars().collect();
        wildcard(&p, &t, '*', '?', |a, b| a == b)
    }

    #[test]
    fn fast_path_agrees_with_lowercasing() {
        let patterns = [
            "",
            "*",
            "?",
            "**",
            "***",
            "a*b?c",
            "*.EXE",
            "tool*",
            "*mid*",
            "pre*suf",
            "c:\\program files\\vendor*\\*\\*.exe",
            "x*y*z",
            "Çay*",
            "*\u{212A}*",
            "k.exe",
            "*?",
            "a*",
            "a*a*a*a*a*b",
        ];
        let texts = [
            "",
            "a",
            "abc",
            "aXbYc",
            "A.exe",
            "k.exe",
            "\u{212A}.exe",
            "tool42.exe",
            "xxMIDyy",
            "PRE---SUF",
            "C:\\Program Files\\Vendor1\\Sub\\app.exe",
            "xyz",
            "XaYbZ",
            "çaykur.exe",
            "K.exe",
            "*",
            "?",
            "ÇAY.EXE",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaac",
            "straße.exe",
        ];
        for p in patterns {
            let compiled = CompiledGlob::new(p);
            let compiled_text = CompiledText::new(p);
            for t in texts {
                let expected = reference(p, t);
                assert_eq!(glob_match(p, t), expected, "{p:?} vs {t:?}");
                assert_eq!(compiled.matches(t), expected, "compiled {p:?} vs {t:?}");
                let expected_contains = t.to_lowercase().contains(&p.to_lowercase());
                assert_eq!(
                    contains_ignore_case(t, p),
                    expected_contains,
                    "{t:?} contains {p:?}"
                );
                let expected_text = if p.contains(['*', '?']) {
                    expected
                } else {
                    expected_contains
                };
                assert_eq!(
                    compiled_text.matches(t),
                    expected_text,
                    "compiled_text {p:?} vs {t:?}"
                );
            }
        }
        // Non-ASCII goes the lowercasing way, so the Kelvin sign is a `k`.
        assert!(glob_match("\u{212A}.exe", "K.EXE"));
        assert!(CompiledGlob::new("k.exe").matches("\u{212A}.exe"));
        assert!(glob_match("çay*", "ÇAYKUR.exe"));
        assert!(CompiledGlob::new("çay*").matches("ÇAYKUR.exe"));
    }
}
