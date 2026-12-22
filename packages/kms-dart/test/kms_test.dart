import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:krusty_kms/krusty_kms.dart';
import 'package:krusty_kms/src/ffi/types.dart' as c;
import 'package:test/test.dart';

void main() {
  group('FFI struct sizes', () {
    test('KmsFelt is 32 bytes', () {
      expect(sizeOf<c.KmsFelt>(), equals(32));
    });

    test('KmsProjectivePoint is 96 bytes', () {
      expect(sizeOf<c.KmsProjectivePoint>(), equals(96));
    });

    test('KmsAffinePoint is 64 bytes', () {
      expect(sizeOf<c.KmsAffinePoint>(), equals(64));
    });

    test('KmsTongoKeyPair is 128 bytes', () {
      expect(sizeOf<c.KmsTongoKeyPair>(), equals(128));
    });

    test('KmsNostrKeyPair is 64 bytes', () {
      expect(sizeOf<c.KmsNostrKeyPair>(), equals(64));
    });

    test('KmsAccountHandle is 16 bytes', () {
      expect(sizeOf<c.KmsAccountHandle>(), equals(16));
    });

    test('KmsAccountState is 40 bytes', () {
      expect(sizeOf<c.KmsAccountState>(), equals(40));
    });

    test('KmsEthSignature is 160 bytes', () {
      expect(sizeOf<c.KmsEthSignature>(), equals(160));
    });
  });

  group('Felt', () {
    test('constructor rejects wrong length', () {
      expect(() => Felt(Uint8List(31)), throwsArgumentError);
      expect(() => Felt(Uint8List(33)), throwsArgumentError);
    });

    test('constructor accepts 32 bytes', () {
      final felt = Felt(Uint8List(32));
      expect(felt.bytes.length, equals(32));
    });

    test('fromHex and toHex roundtrip', () {
      final hex = '0x1234abcd';
      final felt = Felt.fromHex(hex);
      expect(felt.toHex(), equals(hex));
    });

    test('fromHex with 0x0', () {
      final felt = Felt.fromHex('0x0');
      expect(felt.toHex(), equals('0x0'));
    });

    test('fromHex without prefix', () {
      final felt = Felt.fromHex('ff');
      expect(felt.toHex(), equals('0xff'));
    });

    test('equality', () {
      final a = Felt.fromHex('0xabcdef');
      final b = Felt.fromHex('0xabcdef');
      final c = Felt.fromHex('0x123456');
      expect(a, equals(b));
      expect(a, isNot(equals(c)));
    });

    test('hashCode consistency', () {
      final a = Felt.fromHex('0xabcdef');
      final b = Felt.fromHex('0xabcdef');
      expect(a.hashCode, equals(b.hashCode));
    });

    test('bytes returns a copy', () {
      final felt = Felt.fromHex('0x1');
      final b1 = felt.bytes;
      final b2 = felt.bytes;
      expect(identical(b1, b2), isFalse);
      expect(b1, equals(b2));
    });
  });

  group('AffinePoint', () {
    test('equality', () {
      final x = Felt.fromHex('0x1');
      final y = Felt.fromHex('0x2');
      final a = AffinePoint(x, y);
      final b = AffinePoint(x, y);
      expect(a, equals(b));
    });
  });

  group('ProjectivePoint', () {
    test('equality', () {
      final x = Felt.fromHex('0x1');
      final y = Felt.fromHex('0x2');
      final z = Felt.fromHex('0x3');
      final a = ProjectivePoint(x, y, z);
      final b = ProjectivePoint(x, y, z);
      expect(a, equals(b));
    });
  });

  group('NostrKeyPair', () {
    test('stores copies', () {
      final priv = Uint8List(32);
      final pub = Uint8List(32);
      priv[0] = 0xff;
      pub[0] = 0xee;
      final kp = NostrKeyPair(priv, pub);
      priv[0] = 0x00; // mutate original
      expect(kp.privateKey[0], equals(0xff)); // copy is untouched
    });
  });

  group('KmsException', () {
    test('toString includes code and message', () {
      final e = KmsException(-1, 'bad hex');
      expect(e.toString(), contains('-1'));
      expect(e.toString(), contains('bad hex'));
    });

    test('error codes are correct', () {
      expect(KmsException.ok, equals(0));
      expect(KmsException.errInvalidHex, equals(-1));
      expect(KmsException.errInternal, equals(-10));
    });
  });

  group('AccountState', () {
    test('equality', () {
      final a = AccountState(
          balanceLow: 1, balanceHigh: 2, pendingBalanceLow: 3,
          pendingBalanceHigh: 4, nonce: 5);
      final b = AccountState(
          balanceLow: 1, balanceHigh: 2, pendingBalanceLow: 3,
          pendingBalanceHigh: 4, nonce: 5);
      expect(a, equals(b));
    });

    test('toString', () {
      final s = AccountState(
          balanceLow: 10, balanceHigh: 0, pendingBalanceLow: 0,
          pendingBalanceHigh: 0, nonce: 1);
      expect(s.toString(), contains('balanceLow: 10'));
      expect(s.toString(), contains('nonce: 1'));
    });
  });

  group('EthSignature', () {
    test('equality', () {
      final zero = Felt(Uint8List(32));
      final a = EthSignature(rLow: zero, rHigh: zero, sLow: zero, sHigh: zero, v: zero);
      final b = EthSignature(rLow: zero, rHigh: zero, sLow: zero, sHigh: zero, v: zero);
      expect(a, equals(b));
    });
  });

  // Integration tests — only run when KMS_LIB_PATH is set
  final hasLib = Platform.environment.containsKey('KMS_LIB_PATH');

  group('integration', skip: hasLib ? null : 'KMS_LIB_PATH not set', () {
    late Kms kms;

    setUp(() {
      kms = Kms.instance;
    });

    test('getAbiVersion returns (3, 1)', () {
      final (major, minor) = kms.getAbiVersion();
      expect(major, equals(3));
      expect(minor, equals(1));
    });

    test('getVersionString is non-empty', () {
      final version = kms.getVersionString();
      expect(version.isNotEmpty, isTrue);
    });

    test('felt hex roundtrip via C', () {
      const hex = '0x49d36570d4e46f48e99674bd3fcc84644ddd6b96f7c741b1562b82f9e004dc7';
      final felt = kms.feltFromHex(hex);
      final result = kms.feltToHex(felt);
      expect(result, equals('0x${hex.substring(2).padLeft(64, '0')}'));
    });

    test('felt bytes roundtrip via C', () {
      final original = Felt.fromHex('0xdeadbeef');
      final bytesOut = kms.feltToBytesBe(original);
      final roundtrip = kms.feltFromBytesBe(bytesOut);
      expect(roundtrip, equals(original));
    });

    test('generate and validate mnemonic', () {
      final mnemonic = kms.generateMnemonic(12);
      expect(mnemonic.split(' ').length, equals(12));
      kms.validateMnemonic(mnemonic); // should not throw
    });

    test('validate mnemonic rejects garbage', () {
      expect(
        () => kms.validateMnemonic('not a valid mnemonic phrase'),
        throwsA(isA<KmsException>()),
      );
    });

    test('mnemonic to seed produces 64 bytes', () {
      final mnemonic = kms.generateMnemonic(12);
      final seed = kms.mnemonicToSeed(mnemonic);
      expect(seed.length, equals(64));
    });

    test('derive private key', () {
      final mnemonic = kms.generateMnemonic(12);
      final coinTypes = kms.coinTypes;
      final key = kms.derivePrivateKey(
        mnemonic,
        index: 0,
        accountIndex: 0,
        coinType: coinTypes['tongo']!,
      );
      expect(key.bytes.length, equals(32));
    });

    test('derive keypair', () {
      final mnemonic = kms.generateMnemonic(12);
      final coinTypes = kms.coinTypes;
      final kp = kms.deriveKeypair(
        mnemonic,
        index: 0,
        accountIndex: 0,
        coinType: coinTypes['tongo']!,
      );
      expect(kp.privateKey.bytes.length, equals(32));
    });

    test('pedersen hash', () {
      final a = kms.feltFromHex('0x1');
      final b = kms.feltFromHex('0x2');
      final result = kms.pedersenHash(a, b);
      expect(result.bytes.length, equals(32));
      // Deterministic — same inputs yield same output
      final result2 = kms.pedersenHash(a, b);
      expect(result, equals(result2));
    });

    test('poseidon hash many', () {
      final values = [kms.feltFromHex('0x1'), kms.feltFromHex('0x2')];
      final result = kms.poseidonHashMany(values);
      expect(result.bytes.length, equals(32));
    });

    test('coin types are populated', () {
      final ct = kms.coinTypes;
      expect(ct.containsKey('tongo'), isTrue);
      expect(ct.containsKey('starknet'), isTrue);
      expect(ct.containsKey('nostr'), isTrue);
    });

    test('error name and message', () {
      final name = kms.errorName(-1);
      expect(name.isNotEmpty, isTrue);
      final msg = kms.errorMessage(-1);
      expect(msg.isNotEmpty, isTrue);
    });

    test('derive nostr keypair', () {
      final mnemonic = kms.generateMnemonic(12);
      final kp = kms.deriveNostrKeypair(
        mnemonic,
        index: 0,
        accountIndex: 0,
      );
      expect(kp.privateKey.length, equals(32));
      expect(kp.publicKeyXonly.length, equals(32));
    });

    test('projective <-> affine roundtrip', () {
      final mnemonic = kms.generateMnemonic(12);
      final coinTypes = kms.coinTypes;
      final kp = kms.deriveKeypair(
        mnemonic,
        index: 0,
        accountIndex: 0,
        coinType: coinTypes['tongo']!,
      );
      final affine = kms.projectiveToAffine(kp.publicKey);
      final back = kms.projectiveFromAffine(affine);
      final affine2 = kms.projectiveToAffine(back);
      expect(affine, equals(affine2));
    });

    test('account lifecycle through an opaque handle', () {
      final privateKey = kms.feltFromHex('0x2a');
      final contractAddress = kms.feltFromHex('0x1c8');
      void destroyAtTearDown(AccountHandle h) => addTearDown(() {
            try {
              kms.accountDestroy(h);
            } on KmsException catch (e) {
              // Already destroyed by the test body; anything else is real.
              if (e.code != KmsException.errInvalidHandle) rethrow;
            }
          });
      final handle = kms.accountCreateFromPrivateKey(privateKey, contractAddress);
      destroyAtTearDown(handle);
      final other = kms.accountCreateFromMnemonic(
        kms.generateMnemonic(12),
        index: 0,
        accountIndex: 0,
        contractAddress: contractAddress,
      );
      destroyAtTearDown(other);

      expect(handle, isNot(equals(other)));
      expect(handle.toString(), equals('AccountHandle(<opaque>)'));

      const zero = AccountState(
        balanceLow: 0,
        balanceHigh: 0,
        pendingBalanceLow: 0,
        pendingBalanceHigh: 0,
        nonce: 0,
      );
      expect(kms.accountGetState(handle), equals(zero));

      const updated = AccountState(
        balanceLow: 1000,
        balanceHigh: 1,
        pendingBalanceLow: 50,
        pendingBalanceHigh: 2,
        nonce: 5,
      );
      kms.accountUpdateState(handle, updated);
      expect(kms.accountGetState(handle), equals(updated));
      // Each handle addresses its own account.
      expect(kms.accountGetState(other), equals(zero));

      kms.accountDestroy(handle);
      final invalidHandle = throwsA(isA<KmsException>()
          .having((e) => e.code, 'code', KmsException.errInvalidHandle));
      expect(() => kms.accountGetState(handle), invalidHandle);
      expect(() => kms.accountUpdateState(handle, updated), invalidHandle);
      expect(() => kms.accountDestroy(handle), invalidHandle);

      // Destroying one handle leaves the other usable.
      expect(kms.accountGetState(other), equals(zero));
      kms.accountDestroy(other);
    });
  });

  group('Starknet L1', skip: hasLib ? null : 'KMS_LIB_PATH not set', () {
    late Kms kms;

    setUp(() {
      kms = Kms.instance;
    });

    const mnemonic =
        'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
    Uint8List unhex(String text) => Uint8List.fromList([
          for (var i = 0; i < text.length; i += 2)
            int.parse(text.substring(i, i + 2), radix: 16)
        ]);
    // Read when a test runs, from the package directory, where `dart test` runs.
    List<Map<String, dynamic>> readVectors() => (jsonDecode(File(
                '../../crates/kms/tests/fixtures/l1_account_mnemonic_vectors.json')
            .readAsStringSync()) as List)
        .cast<Map<String, dynamic>>();

    test('keys and addresses match the kms vectors under each scheme', () {
      final vectors = readVectors();
      expect(vectors.length, equals(8));
      for (final vector in vectors) {
        final key = kms.l1PublicKey(
          mnemonic,
          schemeTag: vector['tag'] as int,
          accountIndex: vector['account_index'] as int,
          passphrase: vector['passphrase'] as String,
        );
        expect(key, equals(unhex(vector['public_key'] as String)));
        final address = kms.l1Address(schemeTag: vector['tag'] as int, publicKey: key);
        expect(address, equals(unhex(vector['address'] as String)));
      }
    });

    test('an authorization verifies on its hash and on no other', () {
      // The two 128f schemes only: a 128s signature is slow in a debug build.
      for (final vector in readVectors().where((v) => v['tag'] == 3 || v['tag'] == 4)) {
        final hash = unhex(vector['tx_hash'] as String);
        final authorization = kms.l1AuthorizeTx(
          mnemonic,
          schemeTag: vector['tag'] as int,
          accountIndex: vector['account_index'] as int,
          txHash: hash,
          passphrase: vector['passphrase'] as String,
        );
        expect(authorization.length, equals(17121));
        expect(authorization[0], equals(vector['tag']));
        expect(authorization.sublist(1, 33), equals(unhex(vector['public_key'] as String)));
        expect(kms.l1VerifyTx(authorization: authorization, txHash: hash), isTrue);
        final other = Uint8List.fromList(hash)..[0] ^= 1;
        expect(kms.l1VerifyTx(authorization: authorization, txHash: other), isFalse);
      }
    });

    test('unknown tags and wrong lengths are refused', () {
      final hash = Uint8List(32);
      // 2 is KMS_ERR_INVALID_INPUT in kms.h.
      final invalidInput =
          throwsA(isA<KmsException>().having((e) => e.code, 'code', 2));
      expect(() => kms.l1PublicKey(mnemonic, schemeTag: 9, accountIndex: 0), invalidInput);
      expect(() => kms.l1Address(schemeTag: 0, publicKey: hash), invalidInput);
      expect(
          () => kms.l1VerifyTx(authorization: Uint8List.fromList([9, 0]), txHash: hash),
          invalidInput);
      expect(kms.l1VerifyTx(authorization: Uint8List(0), txHash: hash), isFalse);
      expect(kms.l1VerifyTx(authorization: Uint8List.fromList([3, 0]), txHash: hash), isFalse);
      expect(() => kms.l1Address(schemeTag: 3, publicKey: Uint8List(31)), throwsArgumentError);
      // Out of range for the C types: refused, not truncated to another scheme or account.
      expect(() => kms.l1PublicKey(mnemonic, schemeTag: 257, accountIndex: 0), throwsArgumentError);
      expect(() => kms.l1Address(schemeTag: -1, publicKey: hash), throwsArgumentError);
      expect(
          () => kms.l1PublicKey(mnemonic, schemeTag: 3, accountIndex: 0x100000000),
          throwsArgumentError);
      expect(
          () => kms.l1PublicKey(mnemonic, schemeTag: 3, accountIndex: 0x80000000),
          throwsArgumentError);
      expect(
          () => kms.l1AuthorizeTx(mnemonic,
              schemeTag: 3, accountIndex: 0, txHash: Uint8List(33)),
          throwsArgumentError);
    });
  });
}
