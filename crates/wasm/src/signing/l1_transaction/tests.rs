use super::*;
use serde_json::{json, Value};
use wasm_bindgen_test::*;

mod reader;
mod refusals;

const VECTORS: &str = include_str!("../../../../kms/tests/fixtures/l1_transaction_vectors.json");

fn message(error: JsValue) -> String {
    error.as_string().unwrap_or_default()
}

fn js(value: &Value) -> JsValue {
    js_sys::JSON::parse(&value.to_string()).unwrap()
}

/// The address or key whose 32 bytes are all `byte`.
fn a(byte: u8) -> String {
    format!("0x{}", hex::encode([byte; 32]))
}

fn body_of(action: Value, metadata: Value) -> Value {
    json!({
        "sender": a(0xaa), "nonce": "7", "price": "2000000000",
        "action": action, "metadata": metadata,
    })
}

fn one_transfer() -> Value {
    json!({ "kind": "transfers", "triplet": 0, "token_id": 0, "transfers": [
        { "recipient": a(1), "amount": "1000000000000000000" },
    ] })
}

fn alert(level: u8) -> Value {
    json!({ "kind": "alert", "level": level })
}

fn change(triplet: u8, policy: Value) -> Value {
    json!({ "kind": "change_policy", "triplet": triplet, "policy": policy })
}

fn public_key(slot: (u8, u8)) -> Value {
    json!({ "scheme_tag": slot.0, "public_key": a(slot.1) })
}

fn key(first: (u8, u8), second: Option<(u8, u8)>) -> Value {
    json!({ "first": public_key(first), "second": second.map(public_key) })
}

fn rows(rows: &[(bool, u8, u8)]) -> Value {
    rows.iter()
        .map(|&(guardian_required, owner_threshold, delay)| {
            json!({
                "guardian_required": guardian_required,
                "owner_threshold": owner_threshold,
                "delay": delay,
            })
        })
        .collect()
}

fn single_key_policy() -> Value {
    json!({
        "keys": [key((2, 1), None)],
        "transfer_triplets": rows(&[(false, 1, 0)]),
        "change_config_triplets": rows(&[(false, 1, 0)]),
        "guardian": null, "watchers": [],
        "threshold_as_guardian": 1, "threshold_as_watcher": null,
        "delayed_fee_cap": "10000000000000000000000",
    })
}

fn full_policy() -> Value {
    json!({
        "keys": (1..=12).map(|i| key((1, i), Some((2, 0x40 + i)))).collect::<Vec<_>>(),
        "transfer_triplets": rows(&[
            (false, 1, 0), (false, 12, 8), (true, 0, 1), (true, 1, 2), (true, 12, 3), (false, 2, 4),
        ]),
        "change_config_triplets": rows(&[
            (false, 1, 11), (true, 0, 10), (true, 12, 9), (false, 12, 0), (true, 3, 5), (false, 3, 6),
        ]),
        "guardian": a(0x20), "watchers": (0x10..0x16).map(a).collect::<Vec<_>>(),
        "threshold_as_guardian": 6, "threshold_as_watcher": 12,
        "delayed_fee_cap": u128::MAX.to_string(),
    })
}

fn mixed_scheme_policy() -> Value {
    json!({
        "keys": [key((2, 3), Some((4, 1))), key((3, 0), None), key((4, 9), Some((3, 8)))],
        "transfer_triplets": rows(&[(false, 2, 0)]),
        "change_config_triplets": rows(&[(false, 3, 7)]),
        "guardian": null, "watchers": [a(0xaa)],
        "threshold_as_guardian": null, "threshold_as_watcher": 1,
        "delayed_fee_cap": "1",
    })
}

fn guardian_only_policy() -> Value {
    json!({
        "keys": [key((1, 1), None)],
        "transfer_triplets": rows(&[(true, 0, 0)]),
        "change_config_triplets": rows(&[(true, 0, 0), (false, 1, 11)]),
        "guardian": a(0x20), "watchers": [],
        "threshold_as_guardian": null, "threshold_as_watcher": null,
        "delayed_fee_cap": "0",
    })
}

fn sixteen_transfers() -> Value {
    let transfers: Vec<_> = (1..=16u8)
        .map(
            |i| json!({ "recipient": a(i), "amount": (u128::MAX - u128::from(i) + 1).to_string() }),
        )
        .collect();
    json!({
        "sender": a(0xaa), "nonce": u64::MAX.to_string(),
        "price": u128::MAX.to_string(),
        "action": { "kind": "transfers", "triplet": 5, "token_id": 0, "transfers": transfers },
        "metadata": null,
    })
}

/// The bodies of `tools/l1-transaction-vectors.py`, by the names the fixture
/// gives them, written as the objects a JS caller passes.
fn bodies() -> Vec<(&'static str, Value)> {
    let range = format!("0x{}", hex::encode((0..32).collect::<Vec<u8>>()));
    vec![
        ("one_transfer", body_of(one_transfer(), Value::Null)),
        ("sixteen_transfers", sixteen_transfers()),
        (
            "single_key_policy",
            body_of(change(0, single_key_policy()), Value::Null),
        ),
        (
            "full_policy",
            body_of(change(5, full_policy()), Value::Null),
        ),
        (
            "mixed_scheme_policy",
            body_of(change(1, mixed_scheme_policy()), Value::Null),
        ),
        (
            "guardian_only_policy",
            body_of(change(0, guardian_only_policy()), Value::Null),
        ),
        ("alert_two_weeks", body_of(alert(9), Value::Null)),
        ("alert_two_hours", body_of(alert(3), Value::Null)),
        ("alert_clear", body_of(alert(0), Value::Null)),
        ("transfer_metadata", body_of(one_transfer(), json!(range))),
        (
            "transfer_metadata_zeros",
            body_of(one_transfer(), json!(a(0))),
        ),
        ("alert_metadata", body_of(alert(5), json!(a(0x5a)))),
        (
            "full_policy_metadata",
            body_of(change(5, full_policy()), json!(a(0x77))),
        ),
    ]
}

/// Every body of the fixture: the object encodes to the fixture's bytes and
/// hashes to its hash.
#[wasm_bindgen_test]
fn l1_bodies_encode_and_hash_as_the_fixture() {
    let fixture: Value = serde_json::from_str(VECTORS).unwrap();
    let vectors = fixture["vectors"].as_object().unwrap();
    let bodies = bodies();
    assert_eq!(bodies.len(), vectors.len());
    for (name, body) in bodies {
        let vector = &vectors[name];
        let encoding = format!("0x{}", vector["encoding"].as_str().unwrap());
        let hash = format!("0x{}", vector["tx_hash"].as_str().unwrap());
        let chain_id = vector["chain_id"].as_str().unwrap();
        assert_eq!(
            encode_l1_transaction_body(js(&body)).unwrap(),
            encoding,
            "{name}"
        );
        assert_eq!(
            l1_transaction_hash(js(&body), chain_id.into()).unwrap(),
            hash,
            "{name}"
        );
    }
}

fn one() -> Value {
    body_of(one_transfer(), Value::Null)
}

fn encode(body: &Value) -> Result<String, String> {
    encode_l1_transaction_body(js(body)).map_err(message)
}

/// An optional field may be absent, `null` or `undefined`.
#[wasm_bindgen_test]
fn l1_optional_fields_may_be_absent_null_or_undefined() {
    let expected = encode(&one()).unwrap();
    let mut absent = one();
    absent.as_object_mut().unwrap().remove("metadata");
    assert_eq!(encode(&absent).unwrap(), expected);
    let undefined = js(&absent);
    js_sys::Reflect::set(&undefined, &"metadata".into(), &JsValue::UNDEFINED).unwrap();
    assert_eq!(encode_l1_transaction_body(undefined).unwrap(), expected);

    let mut policy = single_key_policy();
    for field in ["guardian", "threshold_as_watcher"] {
        policy.as_object_mut().unwrap().remove(field);
    }
    policy["keys"][0].as_object_mut().unwrap().remove("second");
    assert_eq!(
        encode(&body_of(change(0, policy), Value::Null)).unwrap(),
        encode(&body_of(change(0, single_key_policy()), Value::Null)).unwrap()
    );
}
