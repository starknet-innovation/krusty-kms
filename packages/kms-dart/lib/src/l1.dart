part of 'kms.dart';

const _authLimit = 17121;
const _definitionLimit = 579;
const _bodyLimit = 855;
const _transactionLimit = 35099;
const _textLimit = 4096;
const _jsonLimit = 8192;

typedef _Bytes = (Pointer<Uint8>, int);
typedef _Output = int Function(Pointer<Uint8>, int, Pointer<Size>);
typedef _Transform = int Function(
    Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Size>);

void _checkTag(int tag) {
  if (tag < 1 || tag > 4) throw ArgumentError('Unknown L1 scheme');
}

void _checkIndex(int index) {
  if (index < 0 || index >= 1 << 31) throw ArgumentError('Invalid L1 index');
}

void _checkUnicode(String value) {
  // UTF-8 encoding replaces unpaired surrogates, which would change the key.
  for (var i = 0; i < value.length; i++) {
    final unit = value.codeUnitAt(i);
    if (unit < 0xd800 || unit > 0xdfff) continue;
    if (unit > 0xdbff ||
        ++i >= value.length ||
        (value.codeUnitAt(i) & 0xfc00) != 0xdc00) {
      throw ArgumentError('Invalid Unicode in L1 input');
    }
  }
}

_Bytes _copy(Arena arena, Uint8List? bytes, int max, {int min = 0}) {
  final len = bytes?.length ?? 0;
  if (len < min || len > max) throw ArgumentError('Invalid L1 input length');
  if (len == 0) return (nullptr.cast<Uint8>(), 0);
  final ptr = arena<Uint8>(len);
  ptr.asTypedList(len).setAll(0, bytes!);
  return (ptr, len);
}

/// Public Starknet L1 devnet bindings. Byte arrays contain raw bytes.
extension L1Wallet on Kms {
  _Bytes _text(Arena arena, String text, int max) {
    if (text.length > max) throw ArgumentError('Oversized L1 text');
    _checkUnicode(text);
    // Dart 3.0's codec returns List<int>. Use its byte encoder directly.
    final encoded = utf8.encoder.convert(text);
    try {
      final (ptr, len) = _copy(arena, encoded, max);
      arena.onReleaseAll(() => _secureZero(ptr, len));
      return (ptr, len);
    } finally {
      encoded.fillRange(0, encoded.length, 0);
    }
  }

  Uint8List _result(Arena arena, int capacity, _Output call) {
    final out = arena<Uint8>(capacity);
    final written = arena<Size>();
    _check(call(out, capacity, written));
    if (written.value <= 0 || written.value > capacity) {
      throw const KmsException(KmsException.errInternal, 'Invalid L1 output');
    }
    return Uint8List.fromList(out.asTypedList(written.value));
  }

  Uint8List l1PublicKey(
      String mnemonic, String? passphrase, int tag, int index) {
    _checkTag(tag);
    _checkIndex(index);
    return using((arena) {
      final (m, ml) = _text(arena, mnemonic, _textLimit);
      final (p, pl) = _text(arena, passphrase ?? '', _textLimit);
      return _result(
          arena,
          32,
          (out, cap, written) =>
              _l1.publicKey(m, ml, p, pl, tag, index, out, cap, written));
    });
  }

  Uint8List l1Address(int tag, Uint8List publicKey) {
    _checkTag(tag);
    return using((arena) {
      final (key, len) = _copy(arena, publicKey, 32, min: 32);
      return _result(arena, 32,
          (out, cap, written) => _l1.address(tag, key, len, out, cap, written));
    });
  }

  Uint8List _fromJson(String request, int limit, _Transform fn) {
    return using((arena) {
      final (text, len) = _text(arena, request, _jsonLimit);
      return _result(arena, limit,
          (out, cap, written) => fn(text, len, out, cap, written));
    });
  }

  Uint8List l1DevnetEncodeDefinition(String definitionJson) =>
      _fromJson(definitionJson, _definitionLimit, _l1.encodeDefinition);

  Uint8List l1DevnetEncodeBody(String bodyJson) =>
      _fromJson(bodyJson, _bodyLimit, _l1.encodeBody);

  Uint8List l1DevnetTransactionHash(Uint8List body) {
    return using((arena) {
      final (ptr, len) = _copy(arena, body, _bodyLimit, min: 1);
      return _result(
          arena,
          32,
          (out, cap, written) =>
              _l1.transactionHash(ptr, len, out, cap, written));
    });
  }

  Uint8List authorizeL1Transaction(
      String mnemonic, String? passphrase, int tag, int index, Uint8List hash) {
    _checkTag(tag);
    _checkIndex(index);
    return using((arena) {
      final (h, hl) = _copy(arena, hash, 32, min: 32);
      final (m, ml) = _text(arena, mnemonic, _textLimit);
      final (p, pl) = _text(arena, passphrase ?? '', _textLimit);
      return _result(
          arena,
          _authLimit,
          (out, cap, written) => _l1.authorize(
              m, ml, p, pl, tag, index, h, hl, out, cap, written));
    });
  }

  /// Check key membership separately against trusted account state.
  bool verifyL1Authorization(Uint8List authorization, Uint8List hash) {
    return using((arena) {
      final (h, hl) = _copy(arena, hash, 32, min: 32);
      final (auth, len) = _copy(arena, authorization, _authLimit);
      final valid = arena<Uint8>();
      _check(_l1.verify(auth, len, h, hl, valid));
      return valid.value == 1;
    });
  }

  Uint8List l1DevnetEncodeTransaction(
      Uint8List body, Uint8List? owner, Uint8List? guardian) {
    return using((arena) {
      final (b, bl) = _copy(arena, body, _bodyLimit, min: 1);
      final (o, ol) =
          _copy(arena, owner, _authLimit, min: owner == null ? 0 : 1);
      final (g, gl) =
          _copy(arena, guardian, _authLimit, min: guardian == null ? 0 : 1);
      return _result(
          arena,
          _transactionLimit,
          (out, cap, written) =>
              _l1.encodeTransaction(b, bl, o, ol, g, gl, out, cap, written));
    });
  }
}
