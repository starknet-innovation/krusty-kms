//! What the boundary refuses, and the rules it leaves to Krusty.

use super::*;

/// The same body with one value replaced.
pub(super) fn with(pointer: &str, value: Value) -> Value {
    let mut body = one();
    *body.pointer_mut(pointer).unwrap() = value;
    body
}

#[wasm_bindgen_test]
fn l1_refuses_objects_that_are_not_a_body() {
    let function = js_sys::Function::new_no_args("return 1").into();
    for not_an_object in [
        JsValue::NULL,
        JsValue::UNDEFINED,
        "0x01".into(),
        7.into(),
        function,
    ] {
        assert!(encode_l1_transaction_body(not_an_object).is_err());
    }
    // An array of a struct's fields in order, which serde would read.
    let b = one();
    let transfer = json!([a(1), "1000000000000000000"]);
    assert!(encode(&with("/action/transfers/0", transfer)).is_err());
    let positional = json!([
        b["sender"],
        "7",
        "2000000000",
        "1000000000",
        b["action"],
        null
    ]);
    assert!(encode(&positional).is_err());
    let mut policy = single_key_policy();
    policy["transfer_triplets"][0] = json!([false, 1, 0]);
    assert!(encode(&body_of(change(0, policy), Value::Null)).is_err());
    let mut policy = single_key_policy();
    policy["keys"][0]["first"] = json!([2, a(1)]);
    assert!(encode(&body_of(change(0, policy), Value::Null)).is_err());
    let with_bigint = js(&one());
    let seven = js_sys::BigInt::from(7u32);
    js_sys::Reflect::set(&with_bigint, &"nonce".into(), &seven).unwrap();
    assert!(encode_l1_transaction_body(with_bigint).is_err());
    // More unknown fields, a kind that is not a string, an object in itself.
    let mut policy = single_key_policy();
    policy["transfer_triplets"][0]["wait"] = json!(0);
    assert!(encode(&body_of(change(0, policy), Value::Null)).is_err());
    let mut policy = single_key_policy();
    policy["keys"][0]["second"] = json!({ "scheme_tag": 4, "public_key": a(2), "x": 1 });
    assert!(encode(&body_of(change(0, policy), Value::Null)).is_err());
    assert!(encode(&with("/action/kind", json!(0))).is_err());
    let cyclic = js(&one());
    js_sys::Reflect::set(&cyclic, &"metadata".into(), &cyclic).unwrap();
    assert!(encode_l1_transaction_body(cyclic).is_err());
}

/// A field the shape does not name, at each depth; and a missing one.
#[wasm_bindgen_test]
fn l1_refuses_unknown_and_missing_fields() {
    let mut extra = one();
    extra["memo"] = json!("x");
    assert!(encode(&extra).unwrap_err().contains("memo"));
    let mut misspelt = one();
    misspelt["meta_data"] = json!(a(1));
    assert!(encode(&misspelt).is_err());
    // The body had a `priority` until the network dropped it. A caller that
    // still sends one is refused, not signed for without it.
    let mut earlier = one();
    earlier["priority"] = json!("1000000000");
    let error = encode(&earlier).unwrap_err();
    assert!(error.contains("priority"), "{error}");
    // A policy's fee cap has no default here: it is part of what is signed.
    let mut uncapped = single_key_policy();
    uncapped.as_object_mut().unwrap().remove("delayed_fee_cap");
    let error = encode(&body_of(change(0, uncapped), Value::Null)).unwrap_err();
    assert!(error.contains("delayed_fee_cap"), "{error}");
    // Nor has a transfer's token.
    let mut tokenless = one();
    let action = tokenless["action"].as_object_mut().unwrap();
    action.remove("token_id");
    let error = encode(&tokenless).unwrap_err();
    assert!(error.contains("token_id"), "{error}");
    let mut extra = one();
    extra["action"]["policy"] = single_key_policy();
    assert!(encode(&extra).is_err());
    let mut extra = one();
    extra["action"]["transfers"][0]["memo"] = json!("x");
    assert!(encode(&extra).is_err());
    let mut policy = single_key_policy();
    policy["owners"] = json!([]);
    assert!(encode(&body_of(change(0, policy), Value::Null)).is_err());
    let mut policy = single_key_policy();
    policy["keys"][0]["first"]["scheme"] = json!(2);
    assert!(encode(&body_of(change(0, policy), Value::Null)).is_err());
    let mut missing = one();
    missing.as_object_mut().unwrap().remove("nonce");
    assert!(encode(&missing).unwrap_err().contains("nonce"));
    let mut policy = single_key_policy();
    policy.as_object_mut().unwrap().remove("watchers");
    assert!(encode(&body_of(change(0, policy), Value::Null)).is_err());
    // An action of no kind, or of a kind no action has.
    assert!(encode(&with("/action/kind", json!("Transfers"))).is_err());
    assert!(encode(&with("/action/kind", json!("declare"))).is_err());
    let mut no_kind = one();
    no_kind["action"].as_object_mut().unwrap().remove("kind");
    assert!(encode(&no_kind).is_err());
    assert!(encode(&body_of(
        json!({ "kind": "alert", "level": 9, "triplet": 0 }),
        Value::Null
    ))
    .is_err());
}

#[wasm_bindgen_test]
fn l1_refuses_integers_that_are_not_exact_or_canonical() {
    // A large integer is a decimal string in its one form.
    for nonce in [
        json!(7),
        json!("07"),
        json!("+7"),
        json!("-7"),
        json!(" 7"),
        json!("7 "),
        json!(""),
        json!("0x7"),
        json!("7.0"),
        json!("1e3"),
        json!("٧"),
        json!("18446744073709551616"),
        json!(null),
    ] {
        assert!(encode(&with("/nonce", nonce.clone())).is_err(), "{nonce}");
    }
    assert!(encode(&with("/nonce", json!("0"))).is_ok());
    assert!(encode(&with("/nonce", json!("18446744073709551615"))).is_ok());
    let over = "340282366920938463463374607431768211456";
    for pointer in ["/price", "/action/transfers/0/amount"] {
        assert!(encode(&with(pointer, json!(over))).is_err(), "{pointer}");
        assert!(encode(&with(pointer, json!(7))).is_err(), "{pointer}");
    }
    // A small integer is a number, exact and in range.
    for triplet in [
        json!(256),
        json!(-1),
        json!(1.5),
        json!("0"),
        json!(null),
        json!(true),
    ] {
        assert!(
            encode(&with("/action/triplet", triplet.clone())).is_err(),
            "{triplet}"
        );
    }
    for token_id in [json!(65536), json!(-1), json!("0"), json!(null)] {
        assert!(
            encode(&with("/action/token_id", token_id.clone())).is_err(),
            "{token_id}"
        );
    }
    let error = encode(&with("/action/token_id", json!(1))).unwrap_err();
    assert!(error.contains("unknown token ID 1"), "{error}");
    for level in [json!(256), json!(12), json!("9"), json!(9.5)] {
        assert!(encode(&body_of(
            json!({ "kind": "alert", "level": level }),
            Value::Null
        ))
        .is_err());
    }
    let mut policy = single_key_policy();
    policy["transfer_triplets"][0]["delay"] = json!(12);
    let error = encode(&body_of(change(0, policy), Value::Null)).unwrap_err();
    assert!(error.contains("delay 12"), "{error}");
    let mut policy = single_key_policy();
    policy["transfer_triplets"][0]["guardian_required"] = json!(0);
    assert!(encode(&body_of(change(0, policy), Value::Null)).is_err());
    for tag in [0, 5, 255] {
        let mut policy = single_key_policy();
        policy["keys"][0]["first"]["scheme_tag"] = json!(tag);
        let error = encode(&body_of(change(0, policy), Value::Null)).unwrap_err();
        assert!(
            error.contains(&format!("unknown scheme tag {tag}")),
            "{error}"
        );
    }
}

#[wasm_bindgen_test]
fn l1_refuses_chain_ids_that_are_not_a_name() {
    let hash = |chain_id: JsValue| l1_transaction_hash(js(&one()), chain_id);
    for name in ["SNL1_TESTNET", "1", &"Z".repeat(32)] {
        assert!(hash(name.into()).is_ok(), "{name}");
    }
    for name in ["", "snl1_testnet", "SNL1_TESTNET ", &"Z".repeat(33)] {
        assert!(hash(name.into()).is_err(), "{name:?}");
    }
    // The network number that preceded the name.
    assert!(hash(1.into()).is_err());
    assert!(hash(js_sys::BigInt::from(1u32).into()).is_err());
    assert!(hash(JsValue::UNDEFINED).is_err());
}

#[wasm_bindgen_test]
fn l1_refuses_byte_strings_that_are_not_lowercase_hex_of_the_length() {
    let upper = a(0xaa).to_uppercase().replace("0X", "0x");
    for pointer in ["/sender", "/metadata", "/action/transfers/0/recipient"] {
        for bad in [
            json!(upper),
            json!(&a(1)[2..]),
            json!(&a(1)[..64]),
            json!("0x"),
            json!(7),
        ] {
            assert!(
                encode(&with(pointer, bad.clone())).is_err(),
                "{pointer} {bad}"
            );
        }
        let long = format!("{}00", a(1));
        let error = encode(&with(pointer, json!(long))).unwrap_err();
        assert!(error.contains("is not 32 bytes"), "{error}");
    }
    let mut policy = single_key_policy();
    policy["watchers"] = json!(["0x00"]);
    assert!(encode(&body_of(change(0, policy), Value::Null)).is_err());
    let mut policy = single_key_policy();
    policy["guardian"] = json!(upper);
    assert!(encode(&body_of(change(0, policy), Value::Null)).is_err());
}

/// A rule of the body is Krusty's to name.
#[wasm_bindgen_test]
fn l1_reports_the_rule_a_body_breaks() {
    let error = encode(&with("/action/transfers/0/recipient", json!(a(0xaa)))).unwrap_err();
    assert!(error.contains("a transfer to the sender"), "{error}");
    let error = encode(&body_of(alert(1), Value::Null)).unwrap_err();
    assert!(error.contains("alert level"), "{error}");
    let hash = l1_transaction_hash(js(&with("/action/triplet", json!(6))), "1".into());
    assert!(message(hash.unwrap_err()).contains("triplet 6"));
}

/// The value of a JS expression.
pub(super) fn eval(expression: &str) -> JsValue {
    js_sys::Function::new_no_args(&format!("return {expression}"))
        .call0(&JsValue::NULL)
        .unwrap()
}

fn set(object: &JsValue, pointer: &[&str], value: &JsValue) {
    let (last, path) = pointer.split_last().unwrap();
    let mut target = object.clone();
    for step in path {
        target = js_sys::Reflect::get(&target, &(*step).into()).unwrap();
    }
    js_sys::Reflect::set(&target, &(*last).into(), value).unwrap();
}

/// `JSON.stringify` would leave each of these out, or write `null`, and the
/// optional field would be read as absent. Each is refused.
#[wasm_bindgen_test]
fn l1_refuses_what_json_would_silently_drop() {
    let policy_body = || js(&body_of(change(0, single_key_policy()), Value::Null));
    for dropped in [
        "NaN",
        "Infinity",
        "-Infinity",
        "() => 1",
        "Symbol()",
        "new Date(0)",
        "1.5",
    ] {
        let body = js(&one());
        set(&body, &["metadata"], &eval(dropped));
        assert!(
            encode_l1_transaction_body(body).is_err(),
            "metadata {dropped}"
        );
        for field in ["guardian", "threshold_as_guardian", "threshold_as_watcher"] {
            let body = policy_body();
            set(&body, &["action", "policy", field], &eval(dropped));
            assert!(
                encode_l1_transaction_body(body).is_err(),
                "{field} {dropped}"
            );
        }
        let body = policy_body();
        set(
            &body,
            &["action", "policy", "keys", "0", "second"],
            &eval(dropped),
        );
        assert!(
            encode_l1_transaction_body(body).is_err(),
            "second {dropped}"
        );
    }
    // An inherited field, a getter on a class, a Map, a symbol key: only a
    // plain object is read, and its own fields are all there is.
    let mut one = one();
    one.as_object_mut().unwrap().remove("metadata");
    let one = one.to_string();
    let metadata = a(1);
    for object in [
        format!("Object.assign(Object.create({{ metadata: '{metadata}' }}), {one})"),
        format!("Object.assign(new (class {{ get metadata() {{ return 1 }} }})(), {one})"),
        format!("Object.assign(new Map(), {one})"),
        format!("Object.assign({{ [Symbol()]: 1 }}, {one})"),
    ] {
        assert!(
            encode_l1_transaction_body(eval(&object)).is_err(),
            "{object}"
        );
    }
    // A field that is not enumerable is read, not skipped.
    let hidden = format!(
        "Object.defineProperty({one}, 'metadata', {{ value: '{metadata}', enumerable: false }})"
    );
    let expected = encode(&body_of(one_transfer(), json!(metadata))).unwrap();
    assert_eq!(encode_l1_transaction_body(eval(&hidden)).unwrap(), expected);
    // A null prototype is plain. A getter is read once.
    let bare = format!("Object.assign(Object.create(null), {one})");
    assert!(encode_l1_transaction_body(eval(&bare)).is_ok());
    let flip = format!(
        "(() => {{ let n = 0; return Object.defineProperty({one}, 'nonce', \
         {{ enumerable: true, get() {{ n += 1; return n === 1 ? '7' : '8' }} }}) }})()"
    );
    let seven = encode(&self::one()).unwrap();
    assert_eq!(encode_l1_transaction_body(eval(&flip)).unwrap(), seven);
}
