//! Tests for [`crate::parsers::curl::flags`]. Layout convention is
//! described in `AGENTS.md`.

use super::*;

fn s(args: &[&str]) -> Vec<String> {
    args.iter().map(|a| a.to_string()).collect()
}

fn tokens(args: &[&str]) -> Vec<Token> {
    tokenise(&s(args)).expect("tokenise")
}

#[test]
fn lookup_short_and_long_resolve_same_flag() {
    let by_short = lookup_short('k').expect("k");
    let by_long = lookup_long("insecure").expect("insecure");
    assert_eq!(by_short.id, by_long.id);
    assert_eq!(by_short.id, FlagId::Insecure);
}

#[test]
fn lookup_next_short_and_long_resolve_same_flag() {
    let by_short = lookup_short(':').expect(":");
    let by_long = lookup_long("next").expect("next");
    assert_eq!(by_short.id, by_long.id);
    assert_eq!(by_short.id, FlagId::Next);
    assert_eq!(by_short.kind, FlagKind::Bool);
}

#[test]
fn positional_url() {
    let toks = tokens(&["https://example.test/"]);
    assert_eq!(
        toks,
        vec![Token::Positional("https://example.test/".into())]
    );
}

#[test]
fn long_value_flag_with_separate_arg() {
    let toks = tokens(&["--request", "POST"]);
    assert_eq!(
        toks,
        vec![Token::Known {
            spec: lookup_long("request").unwrap(),
            value: Some("POST".into()),
        }]
    );
}

#[test]
fn long_value_flag_with_equals() {
    let toks = tokens(&["--request=POST"]);
    assert_eq!(
        toks,
        vec![Token::Known {
            spec: lookup_long("request").unwrap(),
            value: Some("POST".into()),
        }]
    );
}

#[test]
fn short_value_flag_with_smashed_value() {
    let toks = tokens(&["-XPOST"]);
    assert_eq!(
        toks,
        vec![Token::Known {
            spec: lookup_short('X').unwrap(),
            value: Some("POST".into()),
        }]
    );
}

#[test]
fn short_bool_cluster() {
    let toks = tokens(&["-kL"]);
    assert_eq!(
        toks,
        vec![
            Token::Known {
                spec: lookup_short('k').unwrap(),
                value: None
            },
            Token::Known {
                spec: lookup_short('L').unwrap(),
                value: None
            },
        ]
    );
}

#[test]
fn long_flag_unique_prefix_resolves() {
    assert_eq!(
        tokens(&["--max-t", "10"]),
        vec![Token::Known {
            spec: lookup_long("max-time").unwrap(),
            value: Some("10".into())
        }]
    );
    assert_eq!(
        tokens(&["--user-a=x"]),
        vec![Token::Known {
            spec: lookup_long("user-agent").unwrap(),
            value: Some("x".into())
        }]
    );
}

#[test]
fn long_flag_exact_match_beats_longer_names() {
    assert_eq!(resolve_long("data").unwrap().id, FlagId::Data);
}

#[test]
fn unknown_or_ambiguous_long_flags_fail_closed() {
    for args in [
        &["--never-heard-of-it"][..],
        &["--mystery=42"],
        &["--no-zzz"],
    ] {
        assert!(
            matches!(tokenise(&s(args)), Err(ParseError::UnknownArgument(_))),
            "{args:?}"
        );
    }
    match tokenise(&s(&["--data-"])) {
        Err(ParseError::Other(m)) => {
            assert!(m.contains("--data-raw") && m.contains("--data-binary"))
        }
        other => panic!("{other:?}"),
    }
    assert!(tokenise(&s(&["--"])).unwrap().is_empty());
}

#[test]
fn unknown_short_flags_fail_closed() {
    for args in [&["-^"][..], &["-s^"], &["-s^L"], &["-^", "https://x"]] {
        assert!(
            matches!(tokenise(&s(args)), Err(ParseError::UnknownArgument(m)) if m == "-^"),
            "{args:?}"
        );
    }
}

#[test]
fn missing_value_for_long_value_flag_errors() {
    let r = tokenise(&s(&["--request"]));
    assert!(matches!(r, Err(ParseError::MissingArgument(_))));
}

#[test]
fn missing_value_for_short_value_flag_errors() {
    let r = tokenise(&s(&["-X"]));
    assert!(matches!(r, Err(ParseError::MissingArgument(_))));
}

#[test]
fn dashdash_treats_remaining_as_positional() {
    let toks = tokens(&["--", "-X", "POST"]);
    assert_eq!(
        toks,
        vec![
            Token::Positional("-X".into()),
            Token::Positional("POST".into()),
        ]
    );
}

#[test]
fn bare_dash_is_positional() {
    let toks = tokens(&["-"]);
    assert_eq!(toks, vec![Token::Positional("-".into())]);
}

#[test]
fn ignored_value_flags_consume_their_value() {
    for (flag, value) in [
        ("-m", "10"),
        ("--max-time", "10"),
        ("--connect-timeout", "5"),
        ("--retry", "3"),
        ("-e", "https://ref.example.test/"),
        ("--proxy-user", "u:p"),
        ("-Q", "DELE x"),
    ] {
        let toks = tokens(&[flag, value, "https://example.test/"]);
        assert_eq!(toks.len(), 2, "{flag}");
        assert!(
            matches!(&toks[0], Token::Known { spec, value: Some(v) }
                if spec.id == FlagId::Ignored && v == value),
            "{flag}: {:?}",
            toks[0]
        );
        assert_eq!(
            toks[1],
            Token::Positional("https://example.test/".into()),
            "{flag}"
        );
    }
}

#[test]
fn ignored_short_with_attached_value() {
    let toks = tokens(&["-m10", "https://example.test/"]);
    assert_eq!(toks.len(), 2);
    assert!(matches!(&toks[0], Token::Known { value: Some(v), .. } if v == "10"));
}

#[test]
fn ignored_flag_without_value_is_missing_argument() {
    assert!(matches!(
        tokenise(&s(&["--max-time"])),
        Err(ParseError::MissingArgument(_))
    ));
}

/// Long options of the local curl's `--help all` as `(short, takes_value)`;
/// `None` when curl is unavailable or its help is unparseable.
fn local_curl_flags() -> Option<std::collections::HashMap<String, (Option<char>, bool)>> {
    let out = std::process::Command::new("curl")
        .args(["--help", "all"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let help = String::from_utf8_lossy(&out.stdout);
    let mut curl_flags = std::collections::HashMap::new();
    for line in help.lines() {
        let mut rest = line.trim_start();
        let mut short = None;
        if let Some(r) = rest.strip_prefix('-').filter(|r| !r.starts_with('-')) {
            short = r.chars().next();
            rest = r.get(3..).unwrap_or("");
        }
        let Some(r) = rest.strip_prefix("--") else {
            continue;
        };
        let mut words = r.split_whitespace();
        let Some(long) = words.next() else { continue };
        let takes_value = words.next().is_some_and(|w| w.starts_with(['<', '[']));
        curl_flags.insert(long.to_string(), (short, takes_value));
    }
    (curl_flags.len() >= 50).then_some(curl_flags)
}

/// Cross-checks the table against the local curl's `--help all`. Flags
/// the installed curl does not know are skipped, so the check is
/// version-tolerant; it is skipped entirely when curl is unavailable.
#[test]
fn flag_arity_agrees_with_local_curl_help() {
    let Some(curl_flags) = local_curl_flags() else {
        return;
    };
    for spec in FLAG_SPECS {
        let Some(long) = spec.long else { continue };
        let Some(&(short, takes_value)) = curl_flags.get(long) else {
            continue;
        };
        assert_eq!(
            spec.kind != FlagKind::Bool,
            takes_value,
            "arity mismatch for --{long}"
        );
        assert_eq!(spec.short, short, "short mismatch for --{long}");
    }
}

/// Every long option the local curl lists must be in the table, so an
/// installed curl never hits the fail-closed unknown-flag path.
#[test]
fn table_covers_every_local_curl_long_option() {
    let Some(curl_flags) = local_curl_flags() else {
        return;
    };
    let mut missing: Vec<&str> = curl_flags
        .keys()
        .map(String::as_str)
        .filter(|long| lookup_long(long).is_none())
        .collect();
    missing.sort_unstable();
    assert!(
        missing.is_empty(),
        "curl options missing from FLAG_SPECS: {}",
        missing
            .iter()
            .map(|l| format!(
                "--{l} ({})",
                if curl_flags[*l].1 { "value" } else { "bool" }
            ))
            .collect::<Vec<_>>()
            .join(", ")
    );
}

#[test]
fn url_flag_equals_form_tokenises_as_known_multivalue() {
    let toks = tokens(&["--url=https://x.test/"]);
    assert_eq!(
        toks,
        vec![Token::Known {
            spec: lookup_long("url").unwrap(),
            value: Some("https://x.test/".into()),
        }]
    );
    assert_eq!(lookup_long("url").unwrap().kind, FlagKind::MultiValue);
}

#[test]
fn security_flags_are_not_ignored() {
    for name in [
        "url",
        "json",
        "connect-to",
        "doh-url",
        "socks5",
        "netrc-file",
        "stderr",
        "url-query",
        "variable",
        "request-target",
        "oauth2-bearer",
    ] {
        let spec = lookup_long(name).unwrap_or_else(|| panic!("--{name} missing"));
        assert_ne!(spec.id, FlagId::Ignored, "--{name}");
        assert_ne!(spec.kind, FlagKind::Bool, "--{name}");
    }
}

fn summarise(args: &[&str]) -> Vec<String> {
    tokens(args)
        .into_iter()
        .map(|t| match t {
            Token::Known { spec, value } => {
                format!("{}={}", spec.short.unwrap(), value.unwrap_or_default())
            }
            Token::Positional(p) => format!("pos:{p}"),
        })
        .collect()
}

#[test]
fn cluster_value_flag_takes_rest_of_token_or_next_slot() {
    let cases: &[(&[&str], &[&str])] = &[
        (&["-sm", "10", "U"], &["s=", "m=10", "pos:U"]),
        (&["-sm10", "U"], &["s=", "m=10", "pos:U"]),
        (&["-so/dev/null", "U"], &["s=", "o=/dev/null", "pos:U"]),
        (&["-so", "out.txt", "U"], &["s=", "o=out.txt", "pos:U"]),
        (
            &["-sSLo", "out", "U"],
            &["s=", "S=", "L=", "o=out", "pos:U"],
        ),
        (&["-kX", "POST", "U"], &["k=", "X=POST", "pos:U"]),
        (&["-XPOST", "U"], &["X=POST", "pos:U"]),
        (&["-m10", "U"], &["m=10", "pos:U"]),
        (&["-sXa=b", "U"], &["s=", "X=a=b", "pos:U"]),
        (&["-sm", "--", "U"], &["s=", "m=--", "pos:U"]),
    ];
    for (argv, expected) in cases {
        assert_eq!(summarise(argv), *expected, "{argv:?}");
    }
}

#[test]
fn cluster_value_flag_without_value_is_missing_argument() {
    for argv in [&["-sm"][..], &["-m"][..]] {
        assert!(matches!(
            tokenise(&s(argv)),
            Err(ParseError::MissingArgument(_))
        ));
    }
}

#[test]
fn cluster_with_unknown_char_fails_closed() {
    assert!(matches!(
        tokenise(&s(&["-s^m10", "U"])),
        Err(ParseError::UnknownArgument(_))
    ));
}
