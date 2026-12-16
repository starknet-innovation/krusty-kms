import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:krusty_kms/krusty_kms.dart';
import 'package:test/test.dart';

dynamic fixture(String key) =>
    jsonDecode(File('../../crates/kms/tests/fixtures/l1_${key}_vectors.json')
        .readAsStringSync());

String hex(Uint8List bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

void main() {
  group('Starknet L1',
      skip: Platform.environment.containsKey('KMS_LIB_PATH')
          ? null
          : 'KMS_LIB_PATH not set', () {
    final wallet = fixture('wallet')[3];
    final String words = wallet['mnemonic'];
    final String password = wallet['passphrase'];
    final hash = Uint8List(32)..fillRange(0, 32, 17);

    test('derives the public Unicode fixture and verifies signatures', () {
      final kms = Kms.instance;
      final key = kms.l1PublicKey(words, password, 4, 0x7fffffff);
      expect(hex(key), wallet['public_key']);
      expect(hex(kms.l1Address(4, key)), wallet['address']);
      final auth =
          kms.authorizeL1Transaction(words, password, 4, 0x7fffffff, hash);
      expect(auth.length, 17121);
      expect(kms.verifyL1Authorization(auth, hash), isTrue);
      auth.last ^= 1;
      expect(kms.verifyL1Authorization(auth, hash), isFalse);
      expect(kms.verifyL1Authorization(Uint8List(0), hash), isFalse);
      expect(kms.l1PublicKey(words, 'a\u0000b', 3, 0),
          isNot(kms.l1PublicKey(words, 'a', 3, 0)));
    });

    test('builds a declared transaction against the public node fixture', () {
      final kms = Kms.instance;
      final request = fixture('request')['minimal'];
      final vector = (fixture('transaction') as List)
          .firstWhere((v) => v['name'] == 'minimal');
      expect(hex(kms.l1DeclaredAddress(jsonEncode(request['declaration']))),
          vector['address']);
      final body = kms.l1EncodeBody(jsonEncode(request));
      expect(hex(body), vector['body']);
      final digest = kms.l1TransactionHash(body);
      expect(hex(digest), vector['hash']);
      final auth = kms.authorizeL1Transaction(words, null, 3, 0, digest);
      final signed = kms.l1EncodeTransaction(body, auth, null);
      expect(signed, orderedEquals([0, ...body, 0, ...auth]));
      expect(() => kms.l1EncodeTransaction(body, null, auth),
          throwsA(isA<KmsException>()));
    });

    test('rejects invalid inputs before narrowing or truncation', () {
      final kms = Kms.instance;
      for (final bad in [-1, 0x80000000, 0x100000003]) {
        expect(() => kms.l1PublicKey(words, null, 3, bad), throwsArgumentError);
        expect(() => kms.l1Address(bad, hash), throwsArgumentError);
      }
      for (final bad in ['\ud800', '\udc00', 'x' * 4097, 'é' * 2049]) {
        expect(() => kms.l1PublicKey(words, bad, 3, 0), throwsArgumentError);
      }
      expect(() => kms.l1Address(3, Uint8List(31)), throwsArgumentError);
      expect(() => kms.verifyL1Authorization(Uint8List.fromList([0]), hash),
          throwsA(isA<KmsException>()));
    });
  });
}
