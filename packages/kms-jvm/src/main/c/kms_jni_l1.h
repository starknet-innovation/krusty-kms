/* Included once by kms_jni.c after the shared error and wipe helpers.
 * Never pin a Java array or keep a pointer into the JVM while signing. */
#ifndef KRUSTY_KMS_JNI_L1_H
#define KRUSTY_KMS_JNI_L1_H

typedef struct {
    uint8_t *data;
    size_t len;
} L1Bytes;

/* Convert directly from a bounded UTF-16 copy to regular UTF-8. Explicit
 * lengths preserve embedded U+0000. Wipe both temporary representations. */
static int32_t l1_text(JNIEnv *env, jstring text, size_t limit, L1Bytes *out) {
    if (text == NULL) return KMS_ERR_NULL_POINTER;
    jsize count = (*env)->GetStringLength(env, text);
    if ((size_t)count > limit) return KMS_ERR_INVALID_INPUT;
    if (count == 0) return KMS_OK;
    size_t capacity = (size_t)count * sizeof(jchar);
    jchar *units = malloc(capacity);
    if (units == NULL) return KMS_ERR_INTERNAL;
    (*env)->GetStringRegion(env, text, 0, count, units);
    int32_t rc = KMS_ERR_INTERNAL;
    if ((*env)->ExceptionCheck(env)) goto done;
    size_t len = 0;
    if (kms_utf16_to_utf8_length(units, (size_t)count, &len, 1) != KMS_UTF16_OK ||
        len > limit) {
        rc = KMS_ERR_INVALID_INPUT;
        goto done;
    }
    out->data = malloc(len);
    if (out->data == NULL) goto done;
    out->len = len;
    kms_utf16_to_utf8_write(units, (size_t)count, (char *)out->data);
    rc = KMS_OK;
done:
    secure_free(units, capacity);
    return rc;
}

/* Copy public data only. Always release the allocation, including if the
 * JVM reports a pending exception after GetByteArrayRegion. */
static int32_t l1_bytes(JNIEnv *env, jbyteArray input, size_t min, size_t max, L1Bytes *out) {
    if (input == NULL) return KMS_ERR_NULL_POINTER;
    jsize len = (*env)->GetArrayLength(env, input);
    if ((size_t)len < min || (size_t)len > max) return KMS_ERR_INVALID_INPUT;
    if (len == 0) return KMS_OK;
    out->data = malloc((size_t)len);
    if (out->data == NULL) return KMS_ERR_INTERNAL;
    out->len = (size_t)len;
    (*env)->GetByteArrayRegion(env, input, 0, len, (jbyte *)out->data);
    return (*env)->ExceptionCheck(env) ? KMS_ERR_INTERNAL : KMS_OK;
}

static int32_t l1_fixed(JNIEnv *env, jbyteArray input, uint8_t out[32]) {
    if (input == NULL) return KMS_ERR_NULL_POINTER;
    if ((*env)->GetArrayLength(env, input) != 32) return KMS_ERR_INVALID_INPUT;
    (*env)->GetByteArrayRegion(env, input, 0, 32, (jbyte *)out);
    return (*env)->ExceptionCheck(env) ? KMS_ERR_INTERNAL : KMS_OK;
}

static jbyteArray l1_result(JNIEnv *env, int32_t rc, const uint8_t *data,
                           size_t written, size_t capacity) {
    if ((*env)->ExceptionCheck(env)) return NULL;
    if (rc != KMS_OK) {
        throw_kms_error(env, rc);
        return NULL;
    }
    if (data == NULL || written == 0 || written > capacity || written > INT32_MAX) {
        throw_kms_error(env, KMS_ERR_INTERNAL);
        return NULL;
    }
    jbyteArray result = (*env)->NewByteArray(env, (jsize)written);
    if (result == NULL) return NULL;
    (*env)->SetByteArrayRegion(env, result, 0, (jsize)written, (const jbyte *)data);
    return (*env)->ExceptionCheck(env) ? NULL : result;
}

static jbyteArray l1_wallet(JNIEnv *env, jstring mnemonic, jstring passphrase,
                            jint tag, jint index, jboolean sign, jbyteArray hash) {
    if (index < 0 || tag < 1 || tag > 4) {
        throw_kms_error(env, KMS_ERR_INVALID_INPUT);
        return NULL;
    }
    uint8_t digest[32];
    int32_t rc = sign ? l1_fixed(env, hash, digest) : KMS_OK;
    L1Bytes words = {0}, pass = {0};
    if (rc == KMS_OK) rc = l1_text(env, mnemonic, KMS_L1_MAX_TEXT_BYTES, &words);
    if (rc == KMS_OK && passphrase != NULL) {
        rc = l1_text(env, passphrase, KMS_L1_MAX_TEXT_BYTES, &pass);
    }
    size_t cap = sign ? KMS_L1_MAX_AUTHORIZATION_BYTES : 32;
    size_t written = 0;
    uint8_t *out = NULL;
    if (rc == KMS_OK) {
        out = malloc(cap);
        if (out == NULL) rc = KMS_ERR_INTERNAL;
    }
    if (rc == KMS_OK && sign) {
        rc = kms_authorize_l1_transaction(words.data, words.len, pass.data, pass.len,
            (uint32_t)tag, (uint32_t)index, digest, sizeof(digest), out, cap, &written);
    } else if (rc == KMS_OK) {
        rc = kms_l1_public_key(words.data, words.len, pass.data, pass.len,
            (uint32_t)tag, (uint32_t)index, out, cap, &written);
    }
    secure_free(words.data, words.len);
    secure_free(pass.data, pass.len);
    jbyteArray result = l1_result(env, rc, out, written, cap);
    free(out);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_io_krustykms_KmsNative_l1PublicKey(
        JNIEnv *env, jclass cls, jstring words, jstring pass, jint tag, jint index) {
    (void)cls;
    return l1_wallet(env, words, pass, tag, index, JNI_FALSE, NULL);
}

JNIEXPORT jbyteArray JNICALL Java_io_krustykms_KmsNative_authorizeL1Transaction(
        JNIEnv *env, jclass cls, jstring words, jstring pass, jint tag, jint index,
        jbyteArray hash) {
    (void)cls;
    return l1_wallet(env, words, pass, tag, index, JNI_TRUE, hash);
}

JNIEXPORT jbyteArray JNICALL Java_io_krustykms_KmsNative_l1Address(
        JNIEnv *env, jclass cls, jint tag, jbyteArray public_key) {
    (void)cls;
    uint8_t key[32], out[32];
    size_t written = 0;
    int32_t rc = l1_fixed(env, public_key, key);
    if (rc == KMS_OK) {
        rc = kms_l1_address((uint32_t)tag, key, sizeof(key), out, sizeof(out), &written);
    }
    return l1_result(env, rc, out, written, sizeof(out));
}

JNIEXPORT jbyteArray JNICALL Java_io_krustykms_KmsNative_l1DevnetEncodeDefinition(
        JNIEnv *env, jclass cls, jstring definition) {
    (void)cls;
    L1Bytes json = {0};
    uint8_t out[KMS_L1_MAX_DEFINITION_BYTES];
    size_t written = 0;
    int32_t rc = l1_text(env, definition, KMS_L1_MAX_JSON_BYTES, &json);
    if (rc == KMS_OK) {
        rc = kms_l1_devnet_encode_definition(json.data, json.len, out, sizeof(out), &written);
    }
    secure_free(json.data, json.len);
    return l1_result(env, rc, out, written, sizeof(out));
}

JNIEXPORT jbyteArray JNICALL Java_io_krustykms_KmsNative_l1DevnetEncodeBody(
        JNIEnv *env, jclass cls, jstring request) {
    (void)cls;
    L1Bytes json = {0};
    uint8_t out[KMS_L1_MAX_BODY_BYTES];
    size_t written = 0;
    int32_t rc = l1_text(env, request, KMS_L1_MAX_JSON_BYTES, &json);
    if (rc == KMS_OK) {
        rc = kms_l1_devnet_encode_body(json.data, json.len, out, sizeof(out), &written);
    }
    secure_free(json.data, json.len);
    return l1_result(env, rc, out, written, sizeof(out));
}

JNIEXPORT jbyteArray JNICALL Java_io_krustykms_KmsNative_l1DevnetTransactionHash(
        JNIEnv *env, jclass cls, jbyteArray body) {
    (void)cls;
    L1Bytes input = {0};
    uint8_t out[32];
    size_t written = 0;
    int32_t rc = l1_bytes(env, body, 1, KMS_L1_MAX_BODY_BYTES, &input);
    if (rc == KMS_OK) {
        rc = kms_l1_devnet_transaction_hash(input.data, input.len, out, sizeof(out), &written);
    }
    free(input.data);
    return l1_result(env, rc, out, written, sizeof(out));
}

JNIEXPORT jboolean JNICALL Java_io_krustykms_KmsNative_verifyL1Authorization(
        JNIEnv *env, jclass cls, jbyteArray authorization, jbyteArray hash) {
    (void)cls;
    L1Bytes auth = {0};
    uint8_t digest[32], valid = 0;
    int32_t rc = l1_fixed(env, hash, digest);
    if (rc == KMS_OK) rc = l1_bytes(env, authorization, 0, KMS_L1_MAX_AUTHORIZATION_BYTES, &auth);
    if (rc == KMS_OK) {
        rc = kms_verify_l1_authorization(auth.data, auth.len, digest, sizeof(digest), &valid);
    }
    free(auth.data);
    if (rc != KMS_OK && !(*env)->ExceptionCheck(env)) throw_kms_error(env, rc);
    return rc == KMS_OK && valid == 1 ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jbyteArray JNICALL Java_io_krustykms_KmsNative_l1DevnetEncodeTransaction(
        JNIEnv *env, jclass cls, jbyteArray body, jbyteArray owner, jbyteArray guardian) {
    (void)cls;
    L1Bytes input = {0}, first = {0}, second = {0};
    int32_t rc = l1_bytes(env, body, 1, KMS_L1_MAX_BODY_BYTES, &input);
    if (rc == KMS_OK && owner != NULL) {
        rc = l1_bytes(env, owner, 1, KMS_L1_MAX_AUTHORIZATION_BYTES, &first);
    }
    if (rc == KMS_OK && guardian != NULL) {
        rc = l1_bytes(env, guardian, 1, KMS_L1_MAX_AUTHORIZATION_BYTES, &second);
    }
    size_t cap = KMS_L1_MAX_TRANSACTION_BYTES, written = 0;
    uint8_t *out = NULL;
    if (rc == KMS_OK) {
        out = malloc(cap);
        if (out == NULL) rc = KMS_ERR_INTERNAL;
    }
    if (rc == KMS_OK) {
        rc = kms_l1_devnet_encode_transaction(input.data, input.len, first.data, first.len,
            second.data, second.len, out, cap, &written);
    }
    free(input.data);
    free(first.data);
    free(second.data);
    jbyteArray result = l1_result(env, rc, out, written, cap);
    free(out);
    return result;
}

#endif
