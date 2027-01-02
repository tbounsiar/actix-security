//! Property tests for the functions that read an input someone else wrote: the
//! path firewall, the Ant patterns, the expression parser, the `hasIpAddress`
//! networks and the LDAP escapes.
//!
//! Each property is checked on generated inputs. A failing one goes into the
//! unit tests of its module with the fix.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use proptest::prelude::*;
use proptest::sample::select;

use actix_security_core::http::security::ant_matcher::AntMatcher;
use actix_security_core::http::security::expression::SecurityExpression;
use actix_security_core::http::security::firewall::check_path;
use actix_security_core::http::security::ip_address::IpAddressMatcher;

/// 4096 cases, or more with `PROPTEST_CASES`.
fn config() -> ProptestConfig {
    ProptestConfig {
        cases: ProptestConfig::default().cases.max(4096),
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// Strings made of `pieces`, up to `max` of them.
fn soup(pieces: &'static [&'static str], max: usize) -> impl Strategy<Value = String> {
    prop::collection::vec(select(pieces), 0..max).prop_map(|pieces| pieces.concat())
}

/// Pieces of a raw path that the firewall accepts on their own.
const PLAIN_PIECES: &[&str] = &[
    "a", "admin", "x", "9", "/", "/", "/", ".", "~", "-", "_", "+", ";", "=", " ", "é", "%20",
    "%61", "%41", "%2b", "%3b", "%C3%A9", "%ff",
];

/// Pieces that it refuses, or that change what a neighbour means: dots,
/// escapes (whole, cut short, doubled), controls.
const HOSTILE_PIECES: &[&str] = &[
    "..", ".", "/", "\\", "%", "%2", "%zz", "%2e", "%2E", "%2f", "%2F", "%5c", "%5C", "%25",
    "%252f", "%00", "%0a", "%0D", "%1f", "%7f", "%7F", "\t", "\n", "\0", "\u{7f}",
];

/// What follows the first `/` of a raw path. Five pieces in six are plain, so
/// that many paths are accepted with several segments.
fn raw_tail() -> impl Strategy<Value = String> {
    let piece = prop_oneof![
        5 => select(PLAIN_PIECES),
        1 => select(HOSTILE_PIECES),
    ];
    prop::collection::vec(piece, 1..8).prop_map(|pieces| pieces.concat())
}

/// Percent-decodes as a router does: `%` and two hexadecimal digits are one
/// byte, anything else is kept.
fn percent_decode(raw: &str) -> Vec<u8> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let escape = (bytes[i] == b'%')
            .then(|| raw.get(i + 1..i + 3))
            .flatten()
            // `from_str_radix` alone would take a sign.
            .filter(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match escape {
            Some(byte) => {
                out.push(byte);
                i += 3;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    out
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn firewall_takes_any_string(raw in any::<String>()) {
        let _ = check_path(&raw);
    }

    /// Once decoded, an accepted path has the separators it had before, no
    /// segment that moves up or stays in place, and nothing left to decode.
    #[test]
    fn an_accepted_path_means_the_same_once_decoded(tail in raw_tail()) {
        let raw = format!("/{tail}");
        // A refused path says nothing here.
        if check_path(&raw).is_err() {
            return Ok(());
        }
        let decoded = percent_decode(&raw);

        prop_assert!(
            !decoded.iter().any(|&b| b < 0x20 || b == 0x7f),
            "{raw:?} decodes to a control character"
        );
        prop_assert!(!decoded.contains(&b'\\'), "{raw:?} decodes to a backslash");
        prop_assert!(!decoded.contains(&b'%'), "{raw:?} can be decoded twice");
        prop_assert_eq!(
            decoded.iter().filter(|&&b| b == b'/').count(),
            raw.matches('/').count(),
            "{:?} decodes to another separator", raw
        );

        let segments: Vec<&[u8]> = decoded.split(|&b| b == b'/').skip(1).collect();
        for (i, segment) in segments.iter().enumerate() {
            prop_assert!(
                *segment != b"." && *segment != b"..",
                "{raw:?} decodes to a dot segment"
            );
            prop_assert!(
                !segment.is_empty() || i + 1 == segments.len(),
                "{raw:?} decodes to an empty segment"
            );
        }
    }

    /// The firewall must not refuse what a client sends in good faith.
    #[test]
    fn a_canonical_path_is_accepted(
        segments in prop::collection::vec("[A-Za-z0-9_~-]{1,8}(\\.[a-z]{1,4})?", 0..5),
        encoded in prop::collection::vec("%(20|2[Bb]|3[Bb]|4[1-9]|6[1-9]|C3%A9)", 0..3),
        trailing_slash in any::<bool>(),
    ) {
        let mut raw = format!("/{}", segments.join("/"));
        raw.push_str(&encoded.concat());
        if trailing_slash && !raw.ends_with('/') {
            raw.push('/');
        }
        prop_assert_eq!(check_path(&raw), Ok(()), "{:?}", raw);
    }
}

const PATTERN_PIECES: &[&str] = &[
    "a", "b", "/", "/", "*", "**", "?", ".", "{", "}", "{id}", "{a}{b}", "/**", "/*", "**/", "é",
];

fn segments(max: usize) -> impl Strategy<Value = Vec<String>> {
    prop::collection::vec("[a-z0-9]{1,5}", 1..max)
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn ant_matcher_takes_any_pattern_and_path(
        pattern in soup(PATTERN_PIECES, 16),
        path in soup(PATTERN_PIECES, 16),
        text in any::<String>(),
    ) {
        let matcher = AntMatcher::new(&pattern);
        let _ = matcher.matches(&path);
        let _ = matcher.matches(&text);
        let _ = matcher.extract_variables(&path);
        let _ = AntMatcher::new(&text).matches(&path);
    }

    #[test]
    fn a_pattern_without_wildcard_matches_no_other_path(
        path in segments(5),
        other in segments(5),
        extra in "[a-z0-9]{1,5}",
    ) {
        let pattern = format!("/{}", path.join("/"));
        let matcher = AntMatcher::new(&pattern);
        prop_assert!(matcher.matches(&pattern));

        let other = format!("/{}", other.join("/"));
        prop_assert_eq!(matcher.matches(&other), other == pattern, "{:?} on {:?}", pattern, other);

        // The paths that differ from the pattern by one segment or one character.
        let longer = format!("{pattern}/{extra}");
        prop_assert!(!matcher.matches(&longer), "{:?} on {:?}", pattern, longer);
        let altered = format!("{pattern}{extra}");
        prop_assert!(!matcher.matches(&altered), "{:?} on {:?}", pattern, altered);
        let shorter = format!("/{}", path[..path.len() - 1].join("/"));
        prop_assert!(!matcher.matches(&shorter), "{:?} on {:?}", pattern, shorter);
    }

    #[test]
    fn a_double_star_covers_what_is_under_its_prefix(
        prefix in prop::collection::vec("[a-z]{1,4}", 1..3),
        below in segments(5),
    ) {
        let prefix = format!("/{}", prefix.join("/"));
        let matcher = AntMatcher::new(&format!("{prefix}/**"));
        let path = format!("{prefix}/{}", below.join("/"));
        prop_assert!(matcher.matches(&path), "{:?}", path);
        // No segment of a prefix holds a digit.
        let elsewhere = format!("/9{}", &path[1..]);
        prop_assert!(!matcher.matches(&elsewhere), "{:?}", elsewhere);
    }

    #[test]
    fn a_single_star_stays_in_its_segment(
        first in "[a-z0-9]{1,5}",
        second in "[a-z0-9]{1,5}",
    ) {
        let matcher = AntMatcher::new("/a/*/z");
        let one_segment = format!("/a/{first}/z");
        let two_segments = format!("/a/{first}/{second}/z");
        prop_assert!(matcher.matches(&one_segment), "{:?}", one_segment);
        prop_assert!(!matcher.matches(&two_segments), "{:?}", two_segments);
    }
}

const EXPRESSION_PIECES: &[&str] = &[
    "hasRole",
    "hasAnyRole",
    "hasAuthority",
    "hasIpAddress",
    "hasPermission",
    "isAuthenticated",
    "permitAll",
    "denyAll",
    "authentication.name",
    "principal.username",
    "authentication",
    "#id",
    "#post.owner",
    "(",
    ")",
    "()",
    "'",
    "\"",
    "'A'",
    "'a:b'",
    ",",
    " ",
    "  ",
    "AND",
    "OR",
    "NOT",
    "and",
    "or",
    "not",
    "&&",
    "||",
    "!",
    "==",
    "!=",
    "=",
    "&",
    "|",
    ".",
    "\\",
    "é",
    "\n",
];

const CALLS: &[&str] = &[
    "hasRole('ADMIN')",
    "hasAnyRole('ADMIN', 'USER')",
    "hasAuthority('users:read')",
    "hasAnyAuthority('a', 'b', 'c')",
    "isAuthenticated()",
    "isAnonymous()",
    "isFullyAuthenticated()",
    "isRememberMe()",
    "permitAll()",
    "denyAll()",
    "hasIpAddress('10.0.0.0/8')",
    "authentication.name == 'alice'",
    "principal.username != 'bob'",
];

#[derive(Debug, Clone)]
enum Tree {
    Call(&'static str),
    Not(Box<Tree>),
    Group(Box<Tree>),
    And(Box<Tree>, Box<Tree>),
    Or(Box<Tree>, Box<Tree>),
}

/// The three spellings of the operators, with the spaces around them.
struct Spelling {
    and: &'static str,
    or: &'static str,
    not: &'static str,
    space: &'static str,
}

const WORDS: Spelling = Spelling {
    and: "AND",
    or: "OR",
    not: "NOT ",
    space: " ",
};
const LOWER_WORDS: Spelling = Spelling {
    and: "and",
    or: "or",
    not: "not  ",
    space: "   ",
};
const SYMBOLS: Spelling = Spelling {
    and: "&&",
    or: "||",
    not: "!",
    space: "",
};

impl Tree {
    fn write(&self, spelling: &Spelling, out: &mut String) {
        match self {
            Tree::Call(call) => out.push_str(call),
            Tree::Not(inner) => {
                out.push_str(spelling.not);
                inner.write(spelling, out);
            }
            Tree::Group(inner) => {
                out.push('(');
                out.push_str(spelling.space);
                inner.write(spelling, out);
                out.push_str(spelling.space);
                out.push(')');
            }
            Tree::And(left, right) | Tree::Or(left, right) => {
                left.write(spelling, out);
                out.push_str(spelling.space);
                out.push_str(if matches!(self, Tree::And(..)) {
                    spelling.and
                } else {
                    spelling.or
                });
                out.push_str(spelling.space);
                right.write(spelling, out);
            }
        }
    }

    fn text(&self, spelling: &Spelling) -> String {
        let mut out = String::new();
        self.write(spelling, &mut out);
        out
    }
}

fn tree() -> impl Strategy<Value = Tree> {
    select(CALLS)
        .prop_map(Tree::Call)
        .prop_recursive(5, 32, 2, |inner| {
            prop_oneof![
                inner.clone().prop_map(|tree| Tree::Not(Box::new(tree))),
                inner.clone().prop_map(|tree| Tree::Group(Box::new(tree))),
                (inner.clone(), inner.clone())
                    .prop_map(|(left, right)| Tree::And(Box::new(left), Box::new(right))),
                (inner.clone(), inner)
                    .prop_map(|(left, right)| Tree::Or(Box::new(left), Box::new(right))),
            ]
        })
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn expression_parser_takes_any_string(
        text in any::<String>(),
        tokens in soup(EXPRESSION_PIECES, 24),
    ) {
        let _ = SecurityExpression::parse(&text);
        let _ = SecurityExpression::parse(&tokens);
    }

    /// `AND`, `and` and `&&` are one operator, and spaces carry no meaning.
    #[test]
    fn an_expression_reads_the_same_in_every_spelling(tree in tree()) {
        let words = tree.text(&WORDS);
        let expected = match SecurityExpression::parse(&words) {
            Ok(expression) => expression.into_ast(),
            Err(error) => return Err(TestCaseError::fail(format!("{words:?}: {error}"))),
        };
        for text in [
            tree.text(&LOWER_WORDS),
            tree.text(&SYMBOLS),
            format!("  {words}\t"),
        ] {
            match SecurityExpression::parse(&text) {
                Ok(expression) => prop_assert_eq!(expression.ast(), &expected, "{:?}", text),
                Err(error) => return Err(TestCaseError::fail(format!("{text:?}: {error}"))),
            }
        }
    }
}

const NETWORK_PIECES: &[&str] = &[
    "0", "1", "10", "127", "255", "256", "999", ".", ".", ":", "::", "ffff", "f", "/", "/8", "/32",
    "/33", "/128", "/129", "/-1", "/+8", " ", "%eth0", "[", "]", "x", "é",
];

/// `noise` with its high bits cleared: an address close to another one once
/// the two are combined with `^`.
fn low_bits(noise: u128, cleared: u32) -> u128 {
    noise.checked_shr(cleared).unwrap_or(0)
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn network_parser_takes_any_string(
        text in any::<String>(),
        pieces in soup(NETWORK_PIECES, 12),
    ) {
        let _ = IpAddressMatcher::new(&text);
        let _ = IpAddressMatcher::new(&pieces);
    }

    #[test]
    fn an_ipv4_network_holds_the_addresses_of_its_prefix(
        network in any::<u32>(),
        prefix in 0u32..=32,
        noise in any::<u32>(),
        cleared in 0u32..=32,
    ) {
        let other = network ^ low_bits(u128::from(noise), cleared) as u32;
        let inside = prefix == 0 || other >> (32 - prefix) == network >> (32 - prefix);

        let spec = format!("{}/{prefix}", Ipv4Addr::from(network));
        let matcher = IpAddressMatcher::new(&spec).expect("a valid network");
        let other = Ipv4Addr::from(other);
        prop_assert_eq!(matcher.matches(IpAddr::V4(other)), inside, "{} in {}", other, spec);
        // An IPv4-mapped address is the IPv4 address.
        prop_assert_eq!(
            matcher.matches(IpAddr::V6(other.to_ipv6_mapped())),
            inside,
            "::ffff:{} in {}", other, spec
        );
        let printed = IpAddressMatcher::new(&matcher.to_string()).expect("its own text");
        prop_assert_eq!(printed.matches(IpAddr::V4(other)), inside, "{} in {}", other, matcher);
    }

    /// `::ffff:a.b.c.d/96+n` is the IPv4 network `a.b.c.d/n`.
    #[test]
    fn an_ipv4_mapped_network_is_the_ipv4_network(
        network in any::<u32>(),
        prefix in 0u32..=32,
        noise in any::<u32>(),
        cleared in 0u32..=32,
    ) {
        let network = Ipv4Addr::from(network);
        let other = Ipv4Addr::from(u32::from(network) ^ low_bits(u128::from(noise), cleared) as u32);
        let plain = IpAddressMatcher::new(&format!("{network}/{prefix}")).expect("a valid network");
        let spec = format!("{}/{}", network.to_ipv6_mapped(), 96 + prefix);
        let mapped = IpAddressMatcher::new(&spec).expect("a valid network");
        prop_assert_eq!(
            mapped.matches(IpAddr::V4(other)),
            plain.matches(IpAddr::V4(other)),
            "{} in {}", other, spec
        );
        prop_assert_eq!(
            mapped.matches(IpAddr::V6(other.to_ipv6_mapped())),
            plain.matches(IpAddr::V4(other)),
            "::ffff:{} in {}", other, spec
        );
    }

    #[test]
    fn an_ipv6_network_holds_the_addresses_of_its_prefix(
        network in any::<u128>(),
        prefix in 0u32..=128,
        noise in any::<u128>(),
        cleared in 0u32..=128,
    ) {
        let other = network ^ low_bits(noise, cleared);
        let inside = prefix == 0 || other >> (128 - prefix) == network >> (128 - prefix);
        let other = Ipv6Addr::from(other);
        // A mapped address is compared as IPv4, which no IPv6 network holds.
        prop_assume!(other.to_ipv4_mapped().is_none());

        let spec = format!("{}/{prefix}", Ipv6Addr::from(network));
        let matcher = IpAddressMatcher::new(&spec).expect("a valid network");
        prop_assert_eq!(matcher.matches(IpAddr::V6(other)), inside, "{} in {}", other, spec);
        let printed = IpAddressMatcher::new(&matcher.to_string()).expect("its own text");
        prop_assert_eq!(printed.matches(IpAddr::V6(other)), inside, "{} in {}", other, matcher);
    }
}

#[cfg(feature = "ldap")]
mod ldap {
    use proptest::prelude::*;

    use actix_security_core::http::security::ldap::{escape_dn, escape_filter};

    use super::{config, soup};

    const VALUE_PIECES: &[&str] = &[
        "a",
        "john",
        " ",
        "  ",
        "#",
        ",",
        "+",
        "\"",
        "\\",
        "<",
        ">",
        ";",
        "=",
        "*",
        "(",
        ")",
        "\0",
        "00",
        "2a",
        "5c",
        "\\2a",
        "\\00",
        "é",
        "uid=",
        "ou=admins",
        ")(uid=*",
        "\n",
    ];

    fn value() -> impl Strategy<Value = String> {
        prop_oneof![soup(VALUE_PIECES, 10), any::<String>()]
    }

    /// Reads a filter value back (RFC 4515): `\` and two hexadecimal digits
    /// are one character. `None` when a `\` is followed by anything else.
    fn unescape_filter(escaped: &str) -> Option<String> {
        let mut out = String::new();
        let mut chars = escaped.char_indices();
        while let Some((i, c)) = chars.next() {
            if c != '\\' {
                out.push(c);
                continue;
            }
            let hex = escaped.get(i + 1..i + 3)?;
            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            let byte = u8::from_str_radix(hex, 16).ok()?;
            out.push(char::from(byte));
            chars.nth(1);
        }
        Some(out)
    }

    /// The characters of an escaped DN value (RFC 4514), each with whether a
    /// `\` protects it.
    fn read_dn_value(escaped: &str) -> Option<Vec<(char, bool)>> {
        let mut out = Vec::new();
        let mut rest = escaped;
        while let Some(c) = rest.chars().next() {
            rest = &rest[c.len_utf8()..];
            if c != '\\' {
                out.push((c, false));
            } else if let Some(after) = rest.strip_prefix("00") {
                out.push(('\0', true));
                rest = after;
            } else {
                let protected = rest.chars().next()?;
                out.push((protected, true));
                rest = &rest[protected.len_utf8()..];
            }
        }
        Some(out)
    }

    proptest! {
        #![proptest_config(config())]

        #[test]
        fn a_filter_value_cannot_change_the_filter(value in value()) {
            let escaped = escape_filter(&value);
            prop_assert!(
                !escaped.contains(['*', '(', ')', '\0']),
                "{value:?} gives {escaped:?}"
            );
            prop_assert_eq!(unescape_filter(&escaped), Some(value));
        }

        #[test]
        fn a_dn_value_cannot_change_the_dn(value in value()) {
            let escaped = escape_dn(&value);
            let Some(read) = read_dn_value(&escaped) else {
                return Err(TestCaseError::fail(format!("{value:?} gives {escaped:?}")));
            };
            let plain: String = read.iter().map(|&(c, _)| c).collect();
            prop_assert_eq!(&plain, &value);

            for &(c, protected) in &read {
                prop_assert!(
                    protected || !matches!(c, ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=' | '\0'),
                    "{value:?} gives {escaped:?}"
                );
            }
            if let Some(&(c, protected)) = read.first() {
                prop_assert!(protected || !matches!(c, ' ' | '#'), "{value:?} gives {escaped:?}");
            }
            if let Some(&(c, protected)) = read.last() {
                prop_assert!(protected || c != ' ', "{value:?} gives {escaped:?}");
            }
        }
    }
}
