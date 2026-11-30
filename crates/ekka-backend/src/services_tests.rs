use super::*;

fn list(json: &str) -> Services {
    serde_json::from_str(json).expect("parses")
}

#[test]
fn a_good_list_becomes_init_and_one_argument() {
    let s = list(
        r#"{"version":1,"services":[{"name":"recorder","command":["/usr/local/bin/rec"],"restart":"on-failure"}]}"#,
    );
    assert!(s.check().is_ok());
    let c = s.main_command();
    assert_eq!(c.len(), 2);
    assert_eq!(c[0], INIT_PATH);
    assert_eq!(
        c[1],
        r#"{"version":1,"services":[{"name":"recorder","command":["/usr/local/bin/rec"],"restart":"on-failure"}]}"#
    );
}

#[test]
fn bad_lists_are_refused() {
    for bad in [
        r#"{"version":2,"services":[{"name":"x1","command":["/a"],"restart":"always"}]}"#,
        r#"{"version":1,"services":[]}"#,
        r#"{"version":1,"services":[{"name":"x1","command":["a"],"restart":"always"}]}"#,
        r#"{"version":1,"services":[{"name":"X","command":["/a"],"restart":"always"}]}"#,
        r#"{"version":1,"services":[{"name":"x1","command":["/a"],"restart":"always"},{"name":"x1","command":["/b"],"restart":"never"}]}"#,
        r#"{"version":1,"services":[{"name":"x1","command":[],"restart":"always"}]}"#,
        r#"{"version":1,"services":[{"name":"cache.v1","command":["/a"],"restart":"always"}]}"#,
        r#"{"version":1,"services":[{"name":"1st","command":["/a"],"restart":"always"}]}"#,
    ] {
        assert!(list(bad).check().is_err(), "{bad}");
    }
}

#[test]
fn unknown_fields_never_parse() {
    let r: Result<Services, _> = serde_json::from_str(
        r#"{"version":1,"services":[{"name":"x1","command":["/a"],"restart":"always","user":"root"}]}"#,
    );
    assert!(r.is_err());
}

fn one(command: &[&str]) -> String {
    serde_json::json!({ "version": 1, "services": [{ "name": "x1", "command": command, "restart": "always" }] })
        .to_string()
}

/// The contract's own rules: a program of at least two characters, and no
/// empty argument after it.
#[test]
fn a_bare_slash_or_an_empty_argument_is_refused() {
    assert!(list(&one(&["/"])).check().is_err(), "a program of '/'");
    assert!(
        list(&one(&["/a", ""])).check().is_err(),
        "an empty argument"
    );
    assert!(list(&one(&["/a", "-v"])).check().is_ok());
}

/// Every limit at its edge and one past it, as ekka-desk-init counts them.
#[test]
fn each_limit_holds_at_its_edge_and_refuses_one_past_it() {
    let services = |n: usize| {
        let s: Vec<_> = (0..n)
            .map(|i| serde_json::json!({ "name": format!("s{i}"), "command": ["/a"], "restart": "never" }))
            .collect();
        serde_json::json!({ "version": 1, "services": s }).to_string()
    };
    assert!(
        list(&services(MAX_SERVICES)).check().is_ok(),
        "eight services"
    );
    assert!(
        list(&services(MAX_SERVICES + 1)).check().is_err(),
        "nine services"
    );

    let named = |n: usize| {
        serde_json::json!({ "version": 1, "services": [{ "name": format!("a{}", "b".repeat(n - 1)),
            "command": ["/a"], "restart": "never" }] })
        .to_string()
    };
    assert!(list(&named(40)).check().is_ok(), "a 40-character name");
    assert!(list(&named(41)).check().is_err(), "a 41-character name");

    let argv = |n: usize| {
        let mut c = vec!["/a".to_string()];
        c.extend((1..n).map(|i| format!("-{i}")));
        serde_json::json!({ "version": 1, "services": [{ "name": "x1", "command": c, "restart": "never" }] })
            .to_string()
    };
    assert!(
        list(&argv(32)).check().is_ok(),
        "32 entries with the program"
    );
    assert!(list(&argv(33)).check().is_err(), "33 entries");

    // 1,024 BYTES, not characters: 512 two-byte characters is the edge.
    let edge = "é".repeat(512);
    assert!(list(&one(&["/a", &edge])).check().is_ok(), "1,024 bytes");
    let past = format!("{edge}x");
    assert!(list(&one(&["/a", &past])).check().is_err(), "1,025 bytes");

    // The whole list is measured as the argument init receives, escapes
    // included: quotes that double in JSON push it past the limit.
    let quotes = "\"".repeat(1024);
    let many: Vec<&str> = std::iter::once("/a")
        .chain(std::iter::repeat_n(quotes.as_str(), 8))
        .collect();
    let l = list(&one(&many));
    assert!(l.argument().len() > MAX_BYTES, "escaped size");
    assert!(l.check().is_err(), "too large once escaped");
}

/// The argument init receives reads back as the same list, quotes and
/// backslashes included.
#[test]
fn the_argument_reads_back_as_the_same_list() {
    let l = list(&one(&["/bin/sh", "-c", r#"echo "a\b" 'c'"#]));
    let back: Services = serde_json::from_str(&l.argument()).expect("reads back");
    assert_eq!(back, l);
}
