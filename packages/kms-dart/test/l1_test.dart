import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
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
    final wallets = fixture('wallet') as List;
    final String words = wallets.first['mnemonic'];
    final hash = Uint8List(32)..fillRange(0, 32, 17);

    test('all schemes match public wallets and signatures', () {
      final kms = Kms.instance;
      expect(wallets, hasLength(4));
      for (final wallet in wallets) {
        final int tag = wallet['tag'];
        final int index = wallet['account_index'];
        final String pass = wallet['passphrase'];
        final key = kms.l1PublicKey(words, pass, tag, index);
        expect(hex(key), wallet['public_key']);
        expect(hex(kms.l1Address(tag, key)), wallet['address']);
        expect(hex(hash), wallet['tx_hash']);
        final auth = kms.authorizeL1Transaction(words, pass, tag, index, hash);
        expect(sha256.convert(auth).toString(), wallet['authorization_sha256']);
        expect(kms.verifyL1Authorization(auth, hash), isTrue);
        auth.last ^= 1;
        expect(kms.verifyL1Authorization(auth, hash), isFalse);
      }
      expect(kms.verifyL1Authorization(Uint8List(0), hash), isFalse);
      expect(kms.l1PublicKey(words, 'a\u0000b', 3, 0),
          isNot(kms.l1PublicKey(words, 'a', 3, 0)));
    });

    test('all actions and signature roles match the public node', () {
      final kms = Kms.instance;
      final requests = fixture('request');
      final vectors = fixture('devnet') as List;
      expect(vectors, hasLength(11));
      final definitions = fixture('definition') as List;
      expect(definitions, hasLength(2));
      for (final definition in definitions) {
        final json = jsonEncode(definition['request']);
        expect(hex(kms.l1DevnetEncodeDefinition(json)), definition['encoded']);
      }
      for (final vector in vectors) {
        final input = requests[vector['name']];
        final body = kms.l1DevnetEncodeBody(jsonEncode(input));
        expect(hex(body), vector['body']);
        final digest = kms.l1DevnetTransactionHash(body);
        expect(hex(digest), vector['hash']);
        Uint8List sign(int tag, int i) =>
            kms.authorizeL1Transaction(words, null, tag, i, digest);
        final owner = input['signer_set'] == 'guardian' ? null : sign(3, 0);
        final guardian = input['signer_set'] == 'owner'
            ? null
            : sign(vector['guardian_tag'] as int, 1);
        final signed = kms.l1DevnetEncodeTransaction(body, owner, guardian);
        expect(sha256.convert(signed).toString(), vector['signed_sha256']);
        expect(() => kms.l1DevnetEncodeTransaction(body, null, null),
            throwsA(isA<KmsException>()));
      }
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
