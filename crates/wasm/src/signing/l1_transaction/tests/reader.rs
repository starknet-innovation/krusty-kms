//! The reader's own refusals: lists, values that throw, and bounds.

use super::refusals::eval;
use super::*;

fn refusal(expression: &str) -> String {
    message(encode_l1_transaction_body(eval(expression)).unwrap_err())
}

/// A list is read by its indices, whatever its iterator says, and only a
/// plain one is taken.
#[wasm_bindgen_test]
fn l1_reads_lists_by_index_and_refuses_lists_that_are_not_plain() {
    let two = super::refusals::with(
        "/action/transfers",
        json!([
            { "recipient": a(1), "amount": "1" },
            { "recipient": a(2), "amount": "1" },
        ]),
    );
    let expected = encode(&two).unwrap();
    // `Array.from` would read one transfer of the two here.
    let patched = format!(
        "(() => {{ const body = {two}; const real = Array.prototype[Symbol.iterator]; \
         Array.prototype[Symbol.iterator] = function* () {{ yield this[0] }}; \
         try {{ return wasmEncode(body) }} finally {{ Array.prototype[Symbol.iterator] = real }} }})()"
    );
    let call = js_sys::Function::new_with_args("wasmEncode", &format!("return {patched}"));
    let encode_js = Closure::<dyn Fn(JsValue) -> JsValue>::new(|body| {
        encode_l1_transaction_body(body).unwrap().into()
    });
    let read = call.call1(&JsValue::NULL, encode_js.as_ref()).unwrap();
    assert_eq!(read.as_string().unwrap(), expected);

    let list = |make: &str| {
        format!("(() => {{ const b = {two}; const t = b.action.transfers; {make}; return b }})()")
    };
    for not_plain in [
        "t[Symbol.iterator] = function* () { yield t[0] }",
        "t.memo = 'x'",
        "delete t[0]",
        "t.length = 3",
        "b.action.transfers = Object.assign(new (class extends Array {})(), t)",
        "b.action.transfers = new Proxy(t, { ownKeys: () => ['0', 'length'] })",
    ] {
        assert!(
            encode_l1_transaction_body(eval(&list(not_plain))).is_err(),
            "{not_plain}"
        );
    }
    assert!(refusal(&list("t[1] = undefined")).contains("plain objects"));
    // Serde's sequence form of a tagged enum.
    assert!(encode(&body_of(json!(["alert", 9]), Value::Null)).is_err());
}

/// A value that throws when read is a refusal like any other, and leaves
/// the module working.
#[wasm_bindgen_test]
fn l1_survives_objects_that_throw() {
    let one_text = one().to_string();
    let revoked = "(() => { const p = Proxy.revocable({}, {}); p.revoke(); return p.proxy })()";
    let thrower = "new Proxy({}, { getPrototypeOf() { throw new Error('boom') } })";
    let keys = "new Proxy({}, { ownKeys() { throw new Error('boom') } })";
    let length = "new Proxy([], { get() { throw new Error('boom') } })";
    for hostile in [revoked, thrower, keys, length] {
        for _ in 0..2_000 {
            assert!(refusal(hostile).contains("cannot be read"));
            let inside = format!("Object.assign({one_text}, {{ metadata: {hostile} }})");
            assert!(refusal(&inside).contains("cannot be read"));
        }
    }
    let getter = format!("Object.defineProperty({one_text}, 'nonce', {{ get() {{ throw 1 }} }})");
    assert!(refusal(&getter).contains("cannot be read"));
    let item = format!(
        "(() => {{ const b = {one_text}; Object.defineProperty(b.action.transfers, 0, \
         {{ enumerable: true, get() {{ throw 1 }} }}); return b }})()"
    );
    assert!(refusal(&item).contains("cannot be read"));
    assert!(encode(&one()).is_ok());
}

/// Each bound of the reader refuses by its own message, and lets through
/// the last value inside it (which the shape then refuses, by another).
#[wasm_bindgen_test]
fn l1_bounds_what_it_reads() {
    let one_text = one().to_string();
    let with_metadata = |metadata: &str| {
        refusal(&format!(
            "Object.assign({one_text}, {{ metadata: {metadata} }})"
        ))
    };
    let shape = "invalid type";
    assert!(with_metadata("'9'.repeat(80)").contains("the metadata is not"));
    assert!(with_metadata("'9'.repeat(81)").contains("a string longer than any field"));
    assert!(with_metadata("Array(64).fill(0)").contains(shape));
    assert!(with_metadata("Array(65).fill(0)").contains("more entries than any has"));
    assert!(with_metadata("Array(20000000)").contains("more entries than any has"));
    assert!(with_metadata("[[[[[[[0]]]]]]]").contains(shape));
    assert!(with_metadata("[[[[[[[[0]]]]]]]]").contains("nested deeper"));
    // The rest of the body is 12 values and these lists 9, so the items
    // make 512 values and 513.
    assert!(
        with_metadata("Array(7).fill(Array(64).fill(0)).concat([Array(43).fill(0)])")
            .contains(shape)
    );
    assert!(
        with_metadata("Array(7).fill(Array(64).fill(0)).concat([Array(44).fill(0)])")
            .contains("more values than any body holds")
    );
    let fields = |count: u32| {
        refusal(&format!(
            "Object.assign({one_text}, {{ metadata: Object.fromEntries(\
             Array.from({{ length: {count} }}, (_, i) => ['k' + i, 0])) }})"
        ))
    };
    assert!(fields(64).contains(shape));
    assert!(fields(65).contains("more entries than any has"));
    let key = |units: u32| {
        refusal(&format!(
            "Object.assign({one_text}, {{ ['k'.repeat({units})]: 1 }})"
        ))
    };
    assert!(key(80).contains("unknown field"));
    assert!(key(81).contains("over-long") && key(81).len() < 200);
    assert!(with_metadata("-0").contains("not an exact integer"));
}
