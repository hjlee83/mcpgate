//! Per-route tool filtering.
//!
//! Tool names are matched as flat opaque strings with Unix-style globs (`*`,
//! `?`, `[...]`), where wildcards match every character including `/`. Deny
//! rules always win, so a tool matching both an allow and a deny pattern is
//! rejected.

pub mod filter;

pub(crate) use filter::check_raw_request;
pub use filter::{
    INVALID_PARAMS_CODE, INVALID_TOOL_CALL_PARAMS_MESSAGE, TOOL_NOT_PERMITTED_CODE,
    TOOL_NOT_PERMITTED_MESSAGE, check_request, filter_response,
};

use std::collections::HashSet;

use serde_json::Value;
use thiserror::Error;

/// Decides which upstream tools a route may expose.
///
/// The trait is object-safe so a route can hold a `Box<dyn ToolPolicy>`.
pub trait ToolPolicy: Send + Sync {
    /// Whether `tool_name` may be exposed through this route.
    fn is_allowed(&self, tool_name: &str) -> bool;

    /// Filter a `tools/list` result, keeping only allowed tools.
    ///
    /// Entries without a string `name` are dropped.
    fn filter_tools_list(&self, tools: Vec<Value>) -> Vec<Value> {
        tools
            .into_iter()
            .filter(|tool| {
                tool.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|name| self.is_allowed(name))
            })
            .collect()
    }
}

/// Pre-partitioned, compiled representation of a list of flat tool globs.
///
/// Patterns are partitioned once at construction time into:
/// - `match_all`: fast path when any pattern is `*` (or equivalent collapsed stars),
/// - `exact`: `O(1)` lookup for literal-only patterns (including escaped literals),
/// - `prefixes`: sorted, prefix-free `<literal>*` prefixes checked in `O(log P)` via
///   binary search (`partition_point`), and
/// - `fallback`: pre-parsed token sequences for all remaining complex globs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct CompiledPatternSet {
    match_all: bool,
    exact: HashSet<String>,
    prefixes: Vec<String>,
    fallback: Vec<Vec<GlobToken>>,
}

impl CompiledPatternSet {
    fn new(patterns: &[String]) -> Self {
        let mut exact = HashSet::new();
        let mut raw_prefixes = Vec::new();
        let mut fallback = Vec::new();

        for pattern in patterns {
            let Ok(tokens) = parse_glob(pattern) else {
                // Invalid patterns never match; keep policy construction infallible.
                continue;
            };

            if matches!(tokens.as_slice(), [GlobToken::Star]) {
                return Self {
                    match_all: true,
                    exact: HashSet::new(),
                    prefixes: Vec::new(),
                    fallback: Vec::new(),
                };
            }

            if let Some(literal) = extract_exact_literal(&tokens) {
                exact.insert(literal);
            } else if let Some(prefix) = extract_prefix_literal(&tokens) {
                raw_prefixes.push(prefix);
            } else {
                fallback.push(tokens);
            }
        }

        raw_prefixes.sort();
        let mut prefixes: Vec<String> = Vec::with_capacity(raw_prefixes.len());
        for prefix in raw_prefixes {
            if prefixes
                .last()
                .is_some_and(|prev| prefix.starts_with(prev.as_str()))
            {
                continue;
            }
            prefixes.push(prefix);
        }

        Self {
            match_all: false,
            exact,
            prefixes,
            fallback,
        }
    }

    fn matches(&self, tool_name: &str) -> bool {
        if self.match_all {
            return true;
        }

        if self.exact.contains(tool_name) {
            return true;
        }

        if !self.prefixes.is_empty() {
            let idx = self
                .prefixes
                .partition_point(|prefix| prefix.as_str() <= tool_name);
            if idx > 0 && tool_name.starts_with(self.prefixes[idx - 1].as_str()) {
                return true;
            }
        }

        self.fallback
            .iter()
            .any(|tokens| match_tokens(tokens, tool_name))
    }
}

fn extract_exact_literal(tokens: &[GlobToken]) -> Option<String> {
    let mut literal = String::with_capacity(tokens.len());
    for token in tokens {
        match token {
            GlobToken::Literal(ch) => literal.push(*ch),
            _ => return None,
        }
    }
    Some(literal)
}

fn extract_prefix_literal(tokens: &[GlobToken]) -> Option<String> {
    let (last, rest) = tokens.split_last()?;
    if !matches!(last, GlobToken::Star) || rest.is_empty() {
        return None;
    }
    extract_exact_literal(rest)
}

/// Glob-based allow/deny policy.
///
/// Semantics:
/// - `denied_tools` is checked first and always wins.
/// - `allowed_tools = None` allows everything that is not denied.
/// - `allowed_tools = Some([])` denies everything.
/// - `allowed_tools = Some([...])` allows only matching tools.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GlobToolPolicy {
    /// Allow-list of tool name globs.
    allowed_tools: Option<Vec<String>>,
    /// Deny-list of tool name globs.
    denied_tools: Vec<String>,
    /// Pre-compiled allow matcher synchronized with `allowed_tools`.
    compiled_allowed: Option<CompiledPatternSet>,
    /// Pre-compiled deny matcher synchronized with `denied_tools`.
    compiled_denied: CompiledPatternSet,
}

impl GlobToolPolicy {
    /// Build a policy from an optional allow-list and a deny-list.
    pub fn new(allowed_tools: Option<Vec<String>>, denied_tools: Vec<String>) -> Self {
        let compiled_allowed = allowed_tools.as_deref().map(CompiledPatternSet::new);
        let compiled_denied = CompiledPatternSet::new(&denied_tools);
        Self {
            allowed_tools,
            denied_tools,
            compiled_allowed,
            compiled_denied,
        }
    }

    /// Return the configured allow-list patterns, if any.
    pub fn allowed_tools(&self) -> Option<&[String]> {
        self.allowed_tools.as_deref()
    }

    /// Return the configured deny-list patterns.
    pub fn denied_tools(&self) -> &[String] {
        &self.denied_tools
    }

    /// Whether `tool_name` is permitted by this policy.
    pub fn is_allowed(&self, tool_name: &str) -> bool {
        self.permits(tool_name)
    }

    /// Filter a `tools/list` result, keeping only allowed tools.
    pub fn filter_tools_list(&self, tools: Vec<Value>) -> Vec<Value> {
        tools
            .into_iter()
            .filter(|tool| {
                tool.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|name| self.permits(name))
            })
            .collect()
    }

    /// Filter a list of bare tool names.
    pub fn filter_names(&self, names: Vec<String>) -> Vec<String> {
        names
            .into_iter()
            .filter(|name| self.permits(name))
            .collect()
    }

    fn permits(&self, tool_name: &str) -> bool {
        if self.compiled_denied.matches(tool_name) {
            return false;
        }

        match &self.compiled_allowed {
            Some(allowed) => allowed.matches(tool_name),
            None => true,
        }
    }
}

impl ToolPolicy for GlobToolPolicy {
    fn is_allowed(&self, tool_name: &str) -> bool {
        self.permits(tool_name)
    }
}

/// Syntax error in a tool glob pattern.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GlobPatternError {
    /// A `[...]` character class was not closed with `]`.
    #[error("unclosed character class `[`")]
    UnclosedClass,
    /// A character range `[start-end]` has `start > end`.
    #[error("invalid character range `{start}-{end}`")]
    InvalidRange { start: char, end: char },
    /// A trailing `\` has no character to escape.
    #[error("trailing escape `\\`")]
    TrailingEscape,
}

/// Validate that `pattern` is a syntactically valid flat tool glob.
pub fn validate_glob_pattern(pattern: &str) -> Result<(), GlobPatternError> {
    parse_glob(pattern).map(|_| ())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GlobToken {
    Star,
    AnyChar,
    Literal(char),
    Class {
        negated: bool,
        items: Vec<ClassItem>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClassItem {
    Single(char),
    Range(char, char),
}

impl GlobToken {
    fn matches_char(&self, ch: char) -> bool {
        match self {
            Self::Star => true,
            Self::AnyChar => true,
            Self::Literal(expected) => ch == *expected,
            Self::Class { negated, items } => {
                let matched = items.iter().any(|item| match *item {
                    ClassItem::Single(expected) => ch == expected,
                    ClassItem::Range(start, end) => (start..=end).contains(&ch),
                });
                if *negated { !matched } else { matched }
            }
        }
    }
}

fn parse_glob(pattern: &str) -> Result<Vec<GlobToken>, GlobPatternError> {
    let mut tokens = Vec::new();
    let mut chars = pattern.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '*' => {
                if !matches!(tokens.last(), Some(GlobToken::Star)) {
                    tokens.push(GlobToken::Star);
                }
            }
            '?' => tokens.push(GlobToken::AnyChar),
            '\\' => {
                let escaped = chars.next().ok_or(GlobPatternError::TrailingEscape)?;
                tokens.push(GlobToken::Literal(escaped));
            }
            '[' => {
                let negated = matches!(chars.peek(), Some('!' | '^'));
                if negated {
                    chars.next();
                }

                let mut items = Vec::new();
                let mut closed = false;

                while let Some(raw) = chars.next() {
                    if raw == ']' && !items.is_empty() {
                        closed = true;
                        break;
                    }

                    let first = if raw == '\\' {
                        chars.next().ok_or(GlobPatternError::UnclosedClass)?
                    } else {
                        raw
                    };

                    if chars.peek() == Some(&'-') {
                        let mut lookahead = chars.clone();
                        lookahead.next(); // consume '-'
                        match lookahead.peek().copied() {
                            Some(']') | None => {
                                // Trailing '-' before ']' (or EOF) is treated as a literal.
                                items.push(ClassItem::Single(first));
                            }
                            Some(_) => {
                                chars.next(); // consume '-'
                                let end_raw =
                                    chars.next().ok_or(GlobPatternError::UnclosedClass)?;
                                let end = if end_raw == '\\' {
                                    chars.next().ok_or(GlobPatternError::UnclosedClass)?
                                } else {
                                    end_raw
                                };
                                if first > end {
                                    return Err(GlobPatternError::InvalidRange {
                                        start: first,
                                        end,
                                    });
                                }
                                items.push(ClassItem::Range(first, end));
                            }
                        }
                    } else {
                        items.push(ClassItem::Single(first));
                    }
                }

                if !closed {
                    return Err(GlobPatternError::UnclosedClass);
                }

                tokens.push(GlobToken::Class { negated, items });
            }
            literal => tokens.push(GlobToken::Literal(literal)),
        }
    }

    Ok(tokens)
}

/// Match `text` as a flat opaque string against pre-parsed `tokens`.
///
/// Wildcards (`*`, `?`, `[...]`) match every character including `/`.
/// Uses a single-star-checkpoint iterative algorithm with `O(P * T)` worst-case
/// time and no exponential backtracking.
fn match_tokens(tokens: &[GlobToken], text: &str) -> bool {
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < text.len() {
        if pi < tokens.len() {
            match &tokens[pi] {
                GlobToken::Star => {
                    star_pi = Some(pi + 1);
                    star_ti = ti;
                    pi += 1;
                    continue;
                }
                token => {
                    let ch = text[ti..].chars().next().expect("ti < text.len()");
                    if token.matches_char(ch) {
                        pi += 1;
                        ti += ch.len_utf8();
                        continue;
                    }
                }
            }
        }

        if let Some(next_pi) = star_pi {
            let ch = text[star_ti..]
                .chars()
                .next()
                .expect("star_ti < text.len()");
            star_ti += ch.len_utf8();
            ti = star_ti;
            pi = next_pi;
        } else {
            return false;
        }
    }

    while pi < tokens.len() && matches!(tokens[pi], GlobToken::Star) {
        pi += 1;
    }

    pi == tokens.len()
}

/// Match `text` as a flat opaque string against `pattern`.
///
/// Invalid patterns return `false`.
#[cfg(test)]
fn flat_glob_match(pattern: &str, text: &str) -> bool {
    let Ok(tokens) = parse_glob(pattern) else {
        return false;
    };
    match_tokens(&tokens, text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tool(name: &str) -> Value {
        json!({"name": name, "description": format!("{name} tool")})
    }

    #[test]
    fn whitelist_allows_only_listed_tools() {
        let policy = GlobToolPolicy::new(Some(vec!["read_file".to_string()]), Vec::new());
        assert!(policy.is_allowed("read_file"));
        assert!(!policy.is_allowed("write_file"));
    }

    #[test]
    fn glob_patterns_match_tool_names() {
        let policy = GlobToolPolicy::new(Some(vec!["read_*".to_string()]), Vec::new());
        assert!(policy.is_allowed("read_file"));
        assert!(policy.is_allowed("read_dir"));
        assert!(!policy.is_allowed("write_file"));
        assert!(!policy.is_allowed("reader"));
    }

    #[test]
    fn blacklist_overrides_whitelist() {
        let policy = GlobToolPolicy::new(
            Some(vec!["read_*".to_string(), "write_*".to_string()]),
            vec!["write_*".to_string()],
        );
        assert!(policy.is_allowed("read_file"));
        assert!(!policy.is_allowed("write_file"));
    }

    #[test]
    fn empty_whitelist_denies_everything() {
        let policy = GlobToolPolicy::new(Some(Vec::new()), Vec::new());
        assert!(!policy.is_allowed("read_file"));
        assert!(!policy.is_allowed("anything"));
    }

    #[test]
    fn missing_whitelist_allows_everything_except_denied() {
        let policy = GlobToolPolicy::new(None, vec!["shell_*".to_string()]);
        assert!(policy.is_allowed("read_file"));
        assert!(policy.is_allowed("write_file"));
        assert!(!policy.is_allowed("shell_exec"));
    }

    #[test]
    fn default_policy_allows_everything() {
        let policy = GlobToolPolicy::default();
        assert!(policy.is_allowed("read_file"));
        assert!(policy.is_allowed("shell_exec"));
    }

    #[test]
    fn filter_tools_list_keeps_only_allowed_tools_in_order() {
        let policy = GlobToolPolicy::new(
            Some(vec!["read_*".to_string()]),
            vec!["read_secret".to_string()],
        );
        let tools = vec![
            tool("read_file"),
            tool("write_file"),
            tool("read_secret"),
            tool("read_dir"),
        ];

        let filtered = policy.filter_tools_list(tools);
        let names: Vec<&str> = filtered
            .iter()
            .map(|value| value["name"].as_str().unwrap())
            .collect();

        assert_eq!(names, vec!["read_file", "read_dir"]);
    }

    #[test]
    fn filter_tools_list_drops_entries_without_a_name() {
        let policy = GlobToolPolicy::default();
        let filtered =
            policy.filter_tools_list(vec![json!({"description": "nameless"}), tool("ok")]);
        assert_eq!(filtered, vec![tool("ok")]);
    }

    #[test]
    fn filter_names_keeps_allowed_names() {
        let policy = GlobToolPolicy::new(None, vec!["shell_*".to_string()]);
        let filtered = policy.filter_names(vec![
            "read_file".to_string(),
            "shell_exec".to_string(),
            "list_dir".to_string(),
        ]);
        assert_eq!(filtered, vec!["read_file", "list_dir"]);
    }

    #[test]
    fn policy_is_object_safe() {
        let policy: Box<dyn ToolPolicy> = Box::new(GlobToolPolicy::new(
            Some(vec!["read_*".to_string()]),
            Vec::new(),
        ));
        assert!(policy.is_allowed("read_file"));
        assert!(!policy.is_allowed("write_file"));

        let filtered = policy.filter_tools_list(vec![tool("read_file"), tool("write_file")]);
        assert_eq!(filtered, vec![tool("read_file")]);
    }

    #[test]
    fn denied_star_patterns_match_slash_delimited_tool_names() {
        let policy = GlobToolPolicy::new(None, vec!["*delete*".to_string()]);
        assert!(!policy.is_allowed("delete_file"));
        assert!(!policy.is_allowed("admin/delete_file"));
        assert!(!policy.is_allowed("org/admin/delete_file"));
        assert!(policy.is_allowed("admin/read_file"));
        assert!(policy.is_allowed("a/b/c"));

        let deny_all = GlobToolPolicy::new(None, vec!["*".to_string()]);
        assert!(!deny_all.is_allowed("read_file"));
        assert!(!deny_all.is_allowed("admin/delete_file"));
        assert!(!deny_all.is_allowed("a/b/c"));
        assert!(!deny_all.is_allowed(""));
    }

    #[test]
    fn allowed_prefix_patterns_match_slash_delimited_tool_names() {
        let policy = GlobToolPolicy::new(Some(vec!["admin/*".to_string()]), Vec::new());
        assert!(policy.is_allowed("admin/delete_file"));
        assert!(policy.is_allowed("admin/nested/tool"));
        assert!(policy.is_allowed("admin/"));
        assert!(!policy.is_allowed("admin"));
        assert!(!policy.is_allowed("a/b/c"));
    }

    #[test]
    fn question_mark_and_char_classes_match_slashes_and_unicode() {
        assert!(flat_glob_match("a?b", "a/b"));
        assert!(flat_glob_match("a?b", "a_b"));
        assert!(flat_glob_match("a?b", "aéb"));
        assert!(!flat_glob_match("a?b", "ab"));
        assert!(!flat_glob_match("a?b", "a//b"));

        assert!(flat_glob_match("[a-z]/[0-9]", "a/5"));
        assert!(!flat_glob_match("[a-z]/[0-9]", "A/5"));
        assert!(flat_glob_match("[!a-z]*", "/delete"));
        assert!(flat_glob_match("[^a-z]*", "/delete"));
        assert!(!flat_glob_match("[!a-z]*", "admin/delete"));
        assert!(flat_glob_match("a[/]b", "a/b"));
        assert!(flat_glob_match("[]a]", "]"));
        assert!(flat_glob_match("[]a]", "a"));
        assert!(flat_glob_match("[a-]", "-"));
        assert!(flat_glob_match("[-a]", "-"));
        assert!(flat_glob_match(r"foo\*bar", "foo*bar"));
        assert!(!flat_glob_match(r"foo\*bar", "fooxxxbar"));
    }

    #[test]
    fn invalid_glob_patterns_are_rejected_and_fail_safely() {
        assert_eq!(
            validate_glob_pattern("[unclosed"),
            Err(GlobPatternError::UnclosedClass)
        );
        assert_eq!(
            validate_glob_pattern("[]"),
            Err(GlobPatternError::UnclosedClass)
        );
        assert_eq!(
            validate_glob_pattern("[!]"),
            Err(GlobPatternError::UnclosedClass)
        );
        assert_eq!(
            validate_glob_pattern("[z-a]"),
            Err(GlobPatternError::InvalidRange {
                start: 'z',
                end: 'a'
            })
        );
        assert_eq!(
            validate_glob_pattern("trailing\\"),
            Err(GlobPatternError::TrailingEscape)
        );

        assert!(!flat_glob_match("[unclosed", "a"));
        assert!(!flat_glob_match("[z-a]", "m"));
        assert!(!flat_glob_match("trailing\\", "trailing\\"));
    }

    #[test]
    fn pathological_wildcards_do_not_backtrack_exponentially() {
        let pattern = "*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b";
        let text = "a".repeat(200);
        assert!(!flat_glob_match(pattern, &text));

        let matching_text = format!("{text}b");
        assert!(flat_glob_match(pattern, &matching_text));
    }

    #[test]
    fn accessors_and_default_preserve_configured_patterns() {
        let default_policy = GlobToolPolicy::default();
        assert_eq!(default_policy, GlobToolPolicy::new(None, Vec::new()));
        assert_eq!(default_policy.allowed_tools(), None);
        assert_eq!(default_policy.denied_tools(), &[] as &[String]);

        let allow = vec!["read_*".to_string(), "ping".to_string()];
        let deny = vec!["read_secret".to_string()];
        let policy = GlobToolPolicy::new(Some(allow.clone()), deny.clone());
        assert_eq!(policy.allowed_tools(), Some(allow.as_slice()));
        assert_eq!(policy.denied_tools(), deny.as_slice());
    }

    #[test]
    fn compiled_pattern_set_partitions_exact_prefixes_fallback_and_invalid() {
        let patterns = vec![
            "exact_tool".to_string(),
            r"escaped\*literal".to_string(),
            "".to_string(),
            "read_file_*".to_string(),
            "read_*".to_string(),
            "read_dir_*".to_string(),
            "read_**".to_string(),
            "admin/*".to_string(),
            "write_*".to_string(),
            r"pre\**".to_string(),
            "*delete*".to_string(),
            "a?b".to_string(),
            "[a-z]*".to_string(),
            "foo*bar".to_string(),
            "[unclosed".to_string(),
            "[z-a]".to_string(),
            "trailing\\".to_string(),
        ];

        let compiled = CompiledPatternSet::new(&patterns);
        assert!(!compiled.match_all);
        assert!(compiled.exact.contains("exact_tool"));
        assert!(compiled.exact.contains("escaped*literal"));
        assert!(compiled.exact.contains(""));
        assert_eq!(compiled.exact.len(), 3);

        // `read_file_*`, `read_dir_*`, and `read_**` are subsumed by `read_*`.
        assert_eq!(compiled.prefixes, vec!["admin/", "pre*", "read_", "write_"]);
        // Only the 4 complex valid globs remain in fallback; invalid globs are dropped.
        assert_eq!(compiled.fallback.len(), 4);

        let match_all = CompiledPatternSet::new(&["read_*".to_string(), "**".to_string()]);
        assert!(match_all.match_all);
        assert!(match_all.exact.is_empty());
        assert!(match_all.prefixes.is_empty());
        assert!(match_all.fallback.is_empty());
    }

    #[test]
    fn compiled_policy_matches_linear_flat_glob_reference() {
        fn linear_permits(allowed: Option<&[String]>, denied: &[String], tool_name: &str) -> bool {
            if denied.iter().any(|p| flat_glob_match(p, tool_name)) {
                return false;
            }
            match allowed {
                Some(patterns) => patterns.iter().any(|p| flat_glob_match(p, tool_name)),
                None => true,
            }
        }

        let candidates = [
            "",
            "a",
            "ab",
            "abc",
            "read",
            "read_",
            "read_file",
            "read_file_v2",
            "read_secret",
            "read_secret/nested",
            "reader",
            "admin",
            "admin/",
            "admin/list",
            "admin/nested/delete_file",
            "admin/read_file",
            "write_file",
            "foo*bar",
            "foo*bar/baz",
            "fooxxxbar",
            "a/b",
            "a_b",
            "aéb",
            "a//b",
            "é_tool",
            "é_nested/tool",
            "{a,b}",
            "{a,b}_extra",
            "[unclosed",
            "trailing\\",
            "zzz",
        ];

        let rule_sets: Vec<(Option<Vec<&str>>, Vec<&str>)> = vec![
            (None, vec![]),
            (Some(vec![]), vec![]),
            (Some(vec![]), vec!["*"]),
            (
                Some(vec![
                    "read_file_*",
                    "read_*",
                    "read_file",
                    "admin/*",
                    "admin/nested/*",
                    r"foo\*bar",
                    r"foo\**",
                    "é_*",
                    "{a,b}",
                    "a?b",
                    "[unclosed",
                    "[z-a]",
                    "trailing\\",
                ]),
                vec![
                    "read_secret*",
                    "read_secret",
                    "*delete*",
                    "admin/nested/delete_*",
                    "[unclosed",
                ],
            ),
            (Some(vec!["*", "read_*"]), vec!["write_*", "admin/nested/*"]),
            (None, vec!["read_file", "read_file_*", "read_*", "a?b", ""]),
            (Some(vec!["", "exact_only", "foo*bar"]), vec!["foo*bar"]),
        ];

        for (allowed_raw, denied_raw) in rule_sets {
            let allowed: Option<Vec<String>> =
                allowed_raw.map(|list| list.into_iter().map(str::to_string).collect());
            let denied: Vec<String> = denied_raw.into_iter().map(str::to_string).collect();
            let policy = GlobToolPolicy::new(allowed.clone(), denied.clone());

            for tool_name in candidates {
                let expected = linear_permits(allowed.as_deref(), &denied, tool_name);
                let actual = policy.is_allowed(tool_name);
                assert_eq!(
                    actual, expected,
                    "mismatch for tool_name={tool_name:?} allowed={allowed:?} denied={denied:?}"
                );
            }
        }
    }

    #[test]
    #[ignore = "performance benchmark; run with cargo test --release --lib policy::tests::benchmark_filter_500_tools_100_globs -- --ignored --nocapture"]
    fn benchmark_filter_500_tools_100_globs() {
        use std::time::Instant;

        let allowed: Vec<String> = (0..25)
            .map(|i| format!("svc{i:02}_*"))
            .chain((25..50).map(|i| format!("exact_tool_{i:02}")))
            .collect();
        let denied: Vec<String> = (0..25)
            .map(|i| format!("svc{i:02}_delete_*"))
            .chain((25..50).map(|i| format!("blocked_tool_{i:02}")))
            .collect();

        let tools: Vec<Value> = (0..500)
            .map(|i| {
                let name = match i % 5 {
                    0 => format!("svc{:02}_read_{i}", i % 25),
                    1 => format!("svc{:02}_delete_{i}", i % 25),
                    2 => format!("exact_tool_{:02}", 25 + (i % 25)),
                    3 => format!("blocked_tool_{:02}", 25 + (i % 25)),
                    _ => format!("other_tool_{i}"),
                };
                tool(&name)
            })
            .collect();

        let policy = GlobToolPolicy::new(Some(allowed.clone()), denied.clone());

        // Verify exact equivalence against linear reference once before timing.
        let linear_kept: Vec<Value> = tools
            .iter()
            .filter(|t| {
                let name = t["name"].as_str().unwrap();
                !denied.iter().any(|p| flat_glob_match(p, name))
                    && allowed.iter().any(|p| flat_glob_match(p, name))
            })
            .cloned()
            .collect();
        let compiled_kept = policy.filter_tools_list(tools.clone());
        assert_eq!(compiled_kept, linear_kept);

        let linear_start = Instant::now();
        let mut linear_total = 0usize;
        for _ in 0..200 {
            let kept: Vec<Value> = tools
                .clone()
                .into_iter()
                .filter(|t| {
                    t.get("name").and_then(Value::as_str).is_some_and(|name| {
                        !denied.iter().any(|p| flat_glob_match(p, name))
                            && allowed.iter().any(|p| flat_glob_match(p, name))
                    })
                })
                .collect();
            linear_total += kept.len();
        }
        let linear_ms = linear_start.elapsed().as_secs_f64() * 1000.0;

        let compiled_start = Instant::now();
        let mut compiled_total = 0usize;
        for _ in 0..200 {
            let kept = policy.filter_tools_list(tools.clone());
            compiled_total += kept.len();
        }
        let compiled_ms = compiled_start.elapsed().as_secs_f64() * 1000.0;

        assert_eq!(compiled_total, linear_total);
        eprintln!(
            "policy_filter_200x500_tools_100_globs: linear={linear_ms:.2} ms ({:.3} ms/resp), compiled={compiled_ms:.2} ms ({:.3} ms/resp), speedup={:.1}x",
            linear_ms / 200.0,
            compiled_ms / 200.0,
            linear_ms / compiled_ms.max(0.001),
        );
    }
}
