//! The independent verifier against docs/vectors/signet-freshness-vectors-v1.json: every answer must match, refusals
//! included. signet's own Python checker is held to the same file by tests/test_freshness_vectors.py.

use signet_verify::json::{loads, Value};
use signet_verify::load_registry;

fn s<'a>(c: &'a Value, k: &str) -> &'a str {
    c.as_obj().unwrap()[k].as_str().unwrap()
}

fn n(c: &Value, k: &str) -> i64 {
    c.as_obj().unwrap()[k].as_int().unwrap()
}

fn vectors() -> std::collections::BTreeMap<String, Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/vectors/signet-freshness-vectors-v1.json"
    );
    loads(&std::fs::read(path).expect("the vectors file"), 1 << 22, 16)
        .expect("the vectors file reads strictly")
}

#[test]
fn registries_that_misuse_the_freshness_purpose_are_refused() {
    let v = vectors();
    let root = v["root"].as_str().unwrap();
    let list = v["refused_registries"].as_arr().unwrap();
    assert!(list.len() >= 2);
    for text in list {
        assert!(load_registry(text.as_str().unwrap().as_bytes(), root, 1).is_err());
    }
}

#[test]
fn every_freshness_answer_matches() {
    let v = vectors();
    let regs = v["registries"].as_arr().unwrap();
    let root = v["root"].as_str().unwrap();
    let (mut wrong, mut count) = (vec![], 0);
    for c in v["cases"].as_arr().unwrap() {
        count += 1;
        let r = load_registry(
            regs[n(c, "registry") as usize].as_str().unwrap().as_bytes(),
            root,
            1,
        )
        .unwrap();
        let got = r.check_freshness(
            s(c, "note").as_bytes(),
            n(c, "now_ms"),
            n(c, "max_age_ms"),
            n(c, "skew_ms"),
        );
        let accept = matches!(c.as_obj().unwrap()["accept"], Value::Bool(true));
        if got.is_ok() != accept {
            wrong.push(format!("{}: expected {accept}, got {got:?}", s(c, "name")));
        }
    }
    assert!(count >= 25, "only {count} cases");
    assert!(wrong.is_empty(), "{wrong:#?}");
}
