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
