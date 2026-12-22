import 'dart:ffi';

import 'package:ffi/ffi.dart';

import '../exceptions.dart';
import 'types.dart';

// Native function typedefs — version
typedef _GetAbiVersionC = Int32 Function(Pointer<Uint32> major, Pointer<Uint32> minor);
typedef _GetAbiVersionDart = int Function(Pointer<Uint32> major, Pointer<Uint32> minor);

typedef _GetVersionStringC = Int32 Function(
    Pointer<Uint8> out, Size outLen, Pointer<Size> outWritten);
typedef _GetVersionStringDart = int Function(
    Pointer<Uint8> out, int outLen, Pointer<Size> outWritten);

// Native function typedefs — felt
typedef _FeltFromHexC = Int32 Function(Pointer<Utf8> hex, Pointer<KmsFelt> out);
typedef _FeltFromHexDart = int Function(Pointer<Utf8> hex, Pointer<KmsFelt> out);

typedef _FeltToHexC = Int32 Function(
    Pointer<KmsFelt> value, Pointer<Uint8> out, Size outLen, Pointer<Size> outWritten);
typedef _FeltToHexDart = int Function(
    Pointer<KmsFelt> value, Pointer<Uint8> out, int outLen, Pointer<Size> outWritten);

typedef _FeltFromBytesBeC = Int32 Function(
    Pointer<Uint8> bytes, Size bytesLen, Pointer<KmsFelt> out);
typedef _FeltFromBytesBeDart = int Function(
    Pointer<Uint8> bytes, int bytesLen, Pointer<KmsFelt> out);

typedef _FeltToBytesBeC = Int32 Function(
    Pointer<KmsFelt> value, Pointer<Uint8> out, Size outLen, Pointer<Size> outWritten);
typedef _FeltToBytesBeDart = int Function(
    Pointer<KmsFelt> value, Pointer<Uint8> out, int outLen, Pointer<Size> outWritten);

// Native function typedefs — point
typedef _ProjectiveFromAffineC = Int32 Function(
    Pointer<KmsAffinePoint> affine, Pointer<KmsProjectivePoint> out);
typedef _ProjectiveFromAffineDart = int Function(
    Pointer<KmsAffinePoint> affine, Pointer<KmsProjectivePoint> out);

typedef _ProjectiveToAffineC = Int32 Function(
    Pointer<KmsProjectivePoint> point, Pointer<KmsAffinePoint> out);
typedef _ProjectiveToAffineDart = int Function(
    Pointer<KmsProjectivePoint> point, Pointer<KmsAffinePoint> out);

// Native function typedefs — hash
typedef _PedersenHashC = Int32 Function(
    Pointer<KmsFelt> left, Pointer<KmsFelt> right, Pointer<KmsFelt> out);
typedef _PedersenHashDart = int Function(
    Pointer<KmsFelt> left, Pointer<KmsFelt> right, Pointer<KmsFelt> out);

typedef _PoseidonHashManyC = Int32 Function(
    Pointer<KmsFelt> values, Size valuesLen, Pointer<KmsFelt> out);
typedef _PoseidonHashManyDart = int Function(
    Pointer<KmsFelt> values, int valuesLen, Pointer<KmsFelt> out);

// Native function typedefs — mnemonic
typedef _GenerateMnemonicC = Int32 Function(
    Uint32 wordCount, Pointer<Uint8> out, Size outLen, Pointer<Size> outWritten);
typedef _GenerateMnemonicDart = int Function(
    int wordCount, Pointer<Uint8> out, int outLen, Pointer<Size> outWritten);

typedef _GenerateMnemonicFromEntropyC = Int32 Function(Pointer<Uint8> entropy,
    Size entropyLen, Pointer<Uint8> out, Size outLen, Pointer<Size> outWritten);
typedef _GenerateMnemonicFromEntropyDart = int Function(Pointer<Uint8> entropy,
    int entropyLen, Pointer<Uint8> out, int outLen, Pointer<Size> outWritten);

typedef _ValidateMnemonicC = Int32 Function(Pointer<Utf8> phrase);
typedef _ValidateMnemonicDart = int Function(Pointer<Utf8> phrase);

typedef _MnemonicToSeedC = Int32 Function(Pointer<Utf8> phrase, Pointer<Utf8> passphrase,
    Pointer<Uint8> out, Size outLen, Pointer<Size> outWritten);
typedef _MnemonicToSeedDart = int Function(Pointer<Utf8> phrase, Pointer<Utf8> passphrase,
    Pointer<Uint8> out, int outLen, Pointer<Size> outWritten);

// Native function typedefs — derivation
typedef _DerivePrivateKeyWithCoinTypeC = Int32 Function(Pointer<Utf8> mnemonic,
    Uint32 index, Uint32 accountIndex, Uint32 coinType, Pointer<Utf8> passphrase, Pointer<KmsFelt> out);
typedef _DerivePrivateKeyWithCoinTypeDart = int Function(Pointer<Utf8> mnemonic,
    int index, int accountIndex, int coinType, Pointer<Utf8> passphrase, Pointer<KmsFelt> out);

typedef _DeriveKeypairWithCoinTypeC = Int32 Function(Pointer<Utf8> mnemonic,
    Uint32 index, Uint32 accountIndex, Uint32 coinType, Pointer<Utf8> passphrase,
    Pointer<KmsTongoKeyPair> out);
typedef _DeriveKeypairWithCoinTypeDart = int Function(Pointer<Utf8> mnemonic,
    int index, int accountIndex, int coinType, Pointer<Utf8> passphrase,
    Pointer<KmsTongoKeyPair> out);

typedef _DeriveNostrPrivateKeyC = Int32 Function(Pointer<Utf8> mnemonic,
    Uint32 index, Uint32 accountIndex, Pointer<Utf8> passphrase, Pointer<Uint8> out);
typedef _DeriveNostrPrivateKeyDart = int Function(Pointer<Utf8> mnemonic,
    int index, int accountIndex, Pointer<Utf8> passphrase, Pointer<Uint8> out);

typedef _DeriveNostrKeypairC = Int32 Function(Pointer<Utf8> mnemonic,
    Uint32 index, Uint32 accountIndex, Pointer<Utf8> passphrase, Pointer<KmsNostrKeyPair> out);
typedef _DeriveNostrKeypairDart = int Function(Pointer<Utf8> mnemonic,
    int index, int accountIndex, Pointer<Utf8> passphrase, Pointer<KmsNostrKeyPair> out);

// Native function typedefs — contract
typedef _CalculateContractAddressC = Int32 Function(
    Pointer<KmsFelt> salt,
    Pointer<KmsFelt> classHash,
    Pointer<KmsFelt> constructorCalldata,
    Size constructorCalldataLen,
    Pointer<KmsFelt> deployerAddress,
    Pointer<KmsFelt> out);
typedef _CalculateContractAddressDart = int Function(
    Pointer<KmsFelt> salt,
    Pointer<KmsFelt> classHash,
    Pointer<KmsFelt> constructorCalldata,
    int constructorCalldataLen,
    Pointer<KmsFelt> deployerAddress,
    Pointer<KmsFelt> out);

typedef _DeriveOzAccountAddressC = Int32 Function(Pointer<KmsFelt> publicKeyX,
    Pointer<KmsFelt> classHash, Pointer<KmsFelt> salt, Pointer<KmsFelt> out);
typedef _DeriveOzAccountAddressDart = int Function(Pointer<KmsFelt> publicKeyX,
    Pointer<KmsFelt> classHash, Pointer<KmsFelt> salt, Pointer<KmsFelt> out);

// Native function typedefs — coin types
typedef _GetCoinTypeC = Uint32 Function();
typedef _GetCoinTypeDart = int Function();

// Native function typedefs — error
typedef _ErrorNameC = Pointer<Utf8> Function(Int32 code);
typedef _ErrorNameDart = Pointer<Utf8> Function(int code);

typedef _ErrorMessageC = Pointer<Utf8> Function(Int32 code);
typedef _ErrorMessageDart = Pointer<Utf8> Function(int code);

// Native function typedefs — account management
typedef _AccountCreateFromMnemonicC = Int32 Function(Pointer<Utf8> mnemonic,
    Uint32 index, Uint32 accountIndex, Pointer<KmsFelt> contractAddress,
    Pointer<Utf8> passphrase, Pointer<KmsAccountHandle> outHandle);
typedef _AccountCreateFromMnemonicDart = int Function(Pointer<Utf8> mnemonic,
    int index, int accountIndex, Pointer<KmsFelt> contractAddress,
    Pointer<Utf8> passphrase, Pointer<KmsAccountHandle> outHandle);

typedef _AccountCreateFromPrivateKeyC = Int32 Function(Pointer<KmsFelt> privateKey,
    Pointer<KmsFelt> contractAddress,
    Pointer<KmsAccountHandle> outHandle);
typedef _AccountCreateFromPrivateKeyDart = int Function(Pointer<KmsFelt> privateKey,
    Pointer<KmsFelt> contractAddress,
    Pointer<KmsAccountHandle> outHandle);

typedef _AccountGetStateC = Int32 Function(
    KmsAccountHandle handle, Pointer<KmsAccountState> outState);
typedef _AccountGetStateDart = int Function(
    KmsAccountHandle handle, Pointer<KmsAccountState> outState);

typedef _AccountUpdateStateC = Int32 Function(
    KmsAccountHandle handle, Pointer<KmsAccountState> state);
typedef _AccountUpdateStateDart = int Function(
    KmsAccountHandle handle, Pointer<KmsAccountState> state);

typedef _AccountDestroyC = Int32 Function(KmsAccountHandle handle);
typedef _AccountDestroyDart = int Function(KmsAccountHandle handle);

// Native function typedefs — proof generation
typedef _GenerateProofC = Int32 Function(KmsAccountHandle handle, Pointer<Utf8> paramsJson,
    Pointer<Uint8> out, Size outLen, Pointer<Size> outWritten);
typedef _GenerateProofDart = int Function(KmsAccountHandle handle, Pointer<Utf8> paramsJson,
    Pointer<Uint8> out, int outLen, Pointer<Size> outWritten);

// Native function typedefs — ElGamal
typedef _ElgamalEncryptC = Int32 Function(
    Pointer<KmsFelt> message, Pointer<KmsProjectivePoint> publicKey,
    Pointer<KmsFelt> random, Pointer<KmsFelt> prefix,
    Pointer<KmsProjectivePoint> outL, Pointer<KmsProjectivePoint> outR,
    Pointer<Uint8> outProofJson, Size outProofJsonLen,
    Pointer<Size> outProofJsonWritten);
typedef _ElgamalEncryptDart = int Function(
    Pointer<KmsFelt> message, Pointer<KmsProjectivePoint> publicKey,
    Pointer<KmsFelt> random, Pointer<KmsFelt> prefix,
    Pointer<KmsProjectivePoint> outL, Pointer<KmsProjectivePoint> outR,
    Pointer<Uint8> outProofJson, int outProofJsonLen,
    Pointer<Size> outProofJsonWritten);

typedef _ElgamalDecryptC = Int32 Function(
    Pointer<KmsProjectivePoint> ciphertextL,
    Pointer<KmsProjectivePoint> ciphertextR,
    Pointer<KmsFelt> privateKey,
    Pointer<KmsProjectivePoint> outPoint);
typedef _ElgamalDecryptDart = int Function(
    Pointer<KmsProjectivePoint> ciphertextL,
    Pointer<KmsProjectivePoint> ciphertextR,
    Pointer<KmsFelt> privateKey,
    Pointer<KmsProjectivePoint> outPoint);

// Native function typedefs — signing
typedef _StarkSignC = Int32 Function(Pointer<KmsFelt> hash,
    Pointer<KmsFelt> privateKey, Pointer<KmsFelt> outR, Pointer<KmsFelt> outS);
typedef _StarkSignDart = int Function(Pointer<KmsFelt> hash,
    Pointer<KmsFelt> privateKey, Pointer<KmsFelt> outR, Pointer<KmsFelt> outS);

typedef _EthSignC = Int32 Function(Pointer<KmsFelt> hash,
    Pointer<Uint8> ethPrivateKeyBytes, Pointer<KmsEthSignature> outSignature);
typedef _EthSignDart = int Function(Pointer<KmsFelt> hash,
    Pointer<Uint8> ethPrivateKeyBytes, Pointer<KmsEthSignature> outSignature);

// Native function typedefs — Starknet L1
typedef _L1AuthorizationLenC = Int32 Function(Uint8 schemeTag, Pointer<Size> outLen);
typedef _L1AuthorizationLenDart = int Function(int schemeTag, Pointer<Size> outLen);

typedef _L1PublicKeyC = Int32 Function(Pointer<Utf8> mnemonic, Uint8 schemeTag,
    Uint32 accountIndex, Pointer<Utf8> passphrase, Pointer<Uint8> out);
typedef _L1PublicKeyDart = int Function(Pointer<Utf8> mnemonic, int schemeTag,
    int accountIndex, Pointer<Utf8> passphrase, Pointer<Uint8> out);

typedef _L1AddressC = Int32 Function(
    Uint8 schemeTag, Pointer<Uint8> publicKey, Pointer<Uint8> out);
typedef _L1AddressDart = int Function(
    int schemeTag, Pointer<Uint8> publicKey, Pointer<Uint8> out);

typedef _L1AuthorizeTxC = Int32 Function(
    Pointer<Utf8> mnemonic,
    Uint8 schemeTag,
    Uint32 accountIndex,
    Pointer<Utf8> passphrase,
    Pointer<Uint8> txHash,
    Pointer<Uint8> out,
    Size outLen,
    Pointer<Size> outWritten);
typedef _L1AuthorizeTxDart = int Function(
    Pointer<Utf8> mnemonic,
    int schemeTag,
    int accountIndex,
    Pointer<Utf8> passphrase,
    Pointer<Uint8> txHash,
    Pointer<Uint8> out,
    int outLen,
    Pointer<Size> outWritten);

typedef _L1VerifyTxC = Int32 Function(Pointer<Uint8> authorization,
    Size authorizationLen, Pointer<Uint8> txHash, Pointer<Uint8> outValid);
typedef _L1VerifyTxDart = int Function(Pointer<Uint8> authorization,
    int authorizationLen, Pointer<Uint8> txHash, Pointer<Uint8> outValid);

// Native function typedefs — calldata encoding
typedef _EncodeCalldataC = Int32 Function(
    Pointer<Utf8> paramsJson, Pointer<Uint8> out, Size outLen,
    Pointer<Size> outWritten);
typedef _EncodeCalldataDart = int Function(
    Pointer<Utf8> paramsJson, Pointer<Uint8> out, int outLen,
    Pointer<Size> outWritten);

class KmsBindings {
  // Version
  static const _abiMajor = 3;
  // The Starknet L1 functions arrived in 3.1.
  static const _abiMinMinor = 1;
  late final _GetAbiVersionDart _getAbiVersion;
  late final _GetVersionStringDart getVersionString;

  // Felt
  late final _FeltFromHexDart feltFromHex;
  late final _FeltToHexDart feltToHex;
  late final _FeltFromBytesBeDart feltFromBytesBe;
  late final _FeltToBytesBeDart feltToBytesBe;

  // Point
  late final _ProjectiveFromAffineDart projectiveFromAffine;
  late final _ProjectiveToAffineDart projectiveToAffine;

  // Hash
  late final _PedersenHashDart pedersenHash;
  late final _PoseidonHashManyDart poseidonHashMany;

  // Mnemonic
  late final _GenerateMnemonicDart generateMnemonic;
  late final _GenerateMnemonicFromEntropyDart generateMnemonicFromEntropy;
  late final _ValidateMnemonicDart validateMnemonic;
  late final _MnemonicToSeedDart mnemonicToSeed;

  // Derivation
  late final _DerivePrivateKeyWithCoinTypeDart derivePrivateKeyWithCoinType;
  late final _DeriveKeypairWithCoinTypeDart deriveKeypairWithCoinType;
  late final _DeriveNostrPrivateKeyDart deriveNostrPrivateKey;
  late final _DeriveNostrKeypairDart deriveNostrKeypair;

  // Contract
  late final _CalculateContractAddressDart calculateContractAddress;
  late final _DeriveOzAccountAddressDart deriveOzAccountAddress;

  // Coin types
  late final _GetCoinTypeDart getCoinTypeTongo;
  late final _GetCoinTypeDart getCoinTypeStarknet;
  late final _GetCoinTypeDart getCoinTypeNostr;

  // Error
  late final _ErrorNameDart errorName;
  late final _ErrorMessageDart errorMessage;

  // Account management
  late final _AccountCreateFromMnemonicDart accountCreateFromMnemonic;
  late final _AccountCreateFromPrivateKeyDart accountCreateFromPrivateKey;
  late final _AccountGetStateDart accountGetState;
  late final _AccountUpdateStateDart accountUpdateState;
  late final _AccountDestroyDart accountDestroy;

  // Proof generation
  late final _GenerateProofDart generateFundProof;
  late final _GenerateProofDart generateTransferProof;
  late final _GenerateProofDart generateRolloverProof;
  late final _GenerateProofDart generateWithdrawProof;
  late final _GenerateProofDart generateRagequitProof;

  // ElGamal
  late final _ElgamalEncryptDart elgamalEncrypt;
  late final _ElgamalEncryptDart elgamalEncryptStrong;
  late final _ElgamalDecryptDart elgamalDecrypt;

  // Signing
  late final _StarkSignDart starkSign;
  late final _EthSignDart ethSign;

  // Starknet L1
  late final _L1AuthorizationLenDart l1AuthorizationLen;
  late final _L1PublicKeyDart l1PublicKey;
  late final _L1AddressDart l1Address;
  late final _L1AuthorizeTxDart l1AuthorizeTx;
  late final _L1VerifyTxDart l1VerifyTx;

  // Calldata encoding
  late final _EncodeCalldataDart encodeErc20Approve;
  late final _EncodeCalldataDart encodeFundCalls;
  late final _EncodeCalldataDart encodeTransferCalls;
  late final _EncodeCalldataDart encodeRolloverCalls;
  late final _EncodeCalldataDart encodeWithdrawCalls;
  late final _EncodeCalldataDart encodeRagequitCalls;

  KmsBindings(DynamicLibrary lib) {
    // Version
    _getAbiVersion = lib.lookupFunction<_GetAbiVersionC, _GetAbiVersionDart>(
        'kms_get_abi_version');
    final (major, minor) = getAbiVersion();
    if (major != _abiMajor || minor < _abiMinMinor) {
      throw KmsException(KmsException.errInternal,
          'Krusty KMS native ABI $_abiMajor.$_abiMinMinor or later in $_abiMajor.x is required, found $major.$minor');
    }
    getVersionString = lib
        .lookupFunction<_GetVersionStringC, _GetVersionStringDart>('kms_get_version_string');

    // Felt
    feltFromHex =
        lib.lookupFunction<_FeltFromHexC, _FeltFromHexDart>('kms_felt_from_hex');
    feltToHex = lib.lookupFunction<_FeltToHexC, _FeltToHexDart>('kms_felt_to_hex');
    feltFromBytesBe =
        lib.lookupFunction<_FeltFromBytesBeC, _FeltFromBytesBeDart>('kms_felt_from_bytes_be');
    feltToBytesBe =
        lib.lookupFunction<_FeltToBytesBeC, _FeltToBytesBeDart>('kms_felt_to_bytes_be');

    // Point
    projectiveFromAffine =
        lib.lookupFunction<_ProjectiveFromAffineC, _ProjectiveFromAffineDart>(
            'kms_projective_from_affine');
    projectiveToAffine =
        lib.lookupFunction<_ProjectiveToAffineC, _ProjectiveToAffineDart>(
            'kms_projective_to_affine');

    // Hash
    pedersenHash =
        lib.lookupFunction<_PedersenHashC, _PedersenHashDart>('kms_pedersen_hash');
    poseidonHashMany =
        lib.lookupFunction<_PoseidonHashManyC, _PoseidonHashManyDart>('kms_poseidon_hash_many');

    // Mnemonic
    generateMnemonic = lib
        .lookupFunction<_GenerateMnemonicC, _GenerateMnemonicDart>('kms_generate_mnemonic');
    generateMnemonicFromEntropy =
        lib.lookupFunction<_GenerateMnemonicFromEntropyC, _GenerateMnemonicFromEntropyDart>(
            'kms_generate_mnemonic_from_entropy');
    validateMnemonic = lib
        .lookupFunction<_ValidateMnemonicC, _ValidateMnemonicDart>('kms_validate_mnemonic');
    mnemonicToSeed =
        lib.lookupFunction<_MnemonicToSeedC, _MnemonicToSeedDart>('kms_mnemonic_to_seed');

    // Derivation
    derivePrivateKeyWithCoinType =
        lib.lookupFunction<_DerivePrivateKeyWithCoinTypeC, _DerivePrivateKeyWithCoinTypeDart>(
            'kms_derive_private_key_with_coin_type');
    deriveKeypairWithCoinType =
        lib.lookupFunction<_DeriveKeypairWithCoinTypeC, _DeriveKeypairWithCoinTypeDart>(
            'kms_derive_keypair_with_coin_type');
    deriveNostrPrivateKey =
        lib.lookupFunction<_DeriveNostrPrivateKeyC, _DeriveNostrPrivateKeyDart>(
            'kms_derive_nostr_private_key');
    deriveNostrKeypair =
        lib.lookupFunction<_DeriveNostrKeypairC, _DeriveNostrKeypairDart>(
            'kms_derive_nostr_keypair');

    // Contract
    calculateContractAddress =
        lib.lookupFunction<_CalculateContractAddressC, _CalculateContractAddressDart>(
            'kms_calculate_contract_address');
    deriveOzAccountAddress =
        lib.lookupFunction<_DeriveOzAccountAddressC, _DeriveOzAccountAddressDart>(
            'kms_derive_oz_account_address');

    // Coin types
    getCoinTypeTongo =
        lib.lookupFunction<_GetCoinTypeC, _GetCoinTypeDart>('kms_get_coin_type_tongo');
    getCoinTypeStarknet =
        lib.lookupFunction<_GetCoinTypeC, _GetCoinTypeDart>('kms_get_coin_type_starknet');
    getCoinTypeNostr =
        lib.lookupFunction<_GetCoinTypeC, _GetCoinTypeDart>('kms_get_coin_type_nostr');

    // Error
    errorName = lib.lookupFunction<_ErrorNameC, _ErrorNameDart>('kms_error_name');
    errorMessage =
        lib.lookupFunction<_ErrorMessageC, _ErrorMessageDart>('kms_error_message');

    // Account management
    accountCreateFromMnemonic =
        lib.lookupFunction<_AccountCreateFromMnemonicC, _AccountCreateFromMnemonicDart>(
            'kms_account_create_from_mnemonic_v3');
    accountCreateFromPrivateKey =
        lib.lookupFunction<_AccountCreateFromPrivateKeyC, _AccountCreateFromPrivateKeyDart>(
            'kms_account_create_from_private_key_v3');
    accountGetState =
        lib.lookupFunction<_AccountGetStateC, _AccountGetStateDart>(
            'kms_account_get_state_v3');
    accountUpdateState =
        lib.lookupFunction<_AccountUpdateStateC, _AccountUpdateStateDart>(
            'kms_account_update_state_v3');
    accountDestroy =
        lib.lookupFunction<_AccountDestroyC, _AccountDestroyDart>(
            'kms_account_destroy_v3');

    // Proof generation
    generateFundProof =
        lib.lookupFunction<_GenerateProofC, _GenerateProofDart>(
            'kms_generate_fund_proof_v3');
    generateTransferProof =
        lib.lookupFunction<_GenerateProofC, _GenerateProofDart>(
            'kms_generate_transfer_proof_v3');
    generateRolloverProof =
        lib.lookupFunction<_GenerateProofC, _GenerateProofDart>(
            'kms_generate_rollover_proof_v3');
    generateWithdrawProof =
        lib.lookupFunction<_GenerateProofC, _GenerateProofDart>(
            'kms_generate_withdraw_proof_v3');
    generateRagequitProof =
        lib.lookupFunction<_GenerateProofC, _GenerateProofDart>(
            'kms_generate_ragequit_proof_v3');

    // ElGamal
    elgamalEncrypt =
        lib.lookupFunction<_ElgamalEncryptC, _ElgamalEncryptDart>(
            'kms_elgamal_encrypt');
    elgamalEncryptStrong =
        lib.lookupFunction<_ElgamalEncryptC, _ElgamalEncryptDart>(
            'kms_elgamal_encrypt_strong');
    elgamalDecrypt =
        lib.lookupFunction<_ElgamalDecryptC, _ElgamalDecryptDart>(
            'kms_elgamal_decrypt');

    // Signing
    starkSign =
        lib.lookupFunction<_StarkSignC, _StarkSignDart>('kms_stark_sign');
    ethSign =
        lib.lookupFunction<_EthSignC, _EthSignDart>('kms_eth_sign');

    // Starknet L1
    l1AuthorizationLen = lib.lookupFunction<_L1AuthorizationLenC, _L1AuthorizationLenDart>(
        'kms_l1_authorization_len');
    l1PublicKey =
        lib.lookupFunction<_L1PublicKeyC, _L1PublicKeyDart>('kms_l1_public_key');
    l1Address = lib.lookupFunction<_L1AddressC, _L1AddressDart>('kms_l1_address');
    l1AuthorizeTx =
        lib.lookupFunction<_L1AuthorizeTxC, _L1AuthorizeTxDart>('kms_l1_authorize_tx');
    l1VerifyTx = lib.lookupFunction<_L1VerifyTxC, _L1VerifyTxDart>('kms_l1_verify_tx');

    // Calldata encoding
    encodeErc20Approve =
        lib.lookupFunction<_EncodeCalldataC, _EncodeCalldataDart>(
            'kms_encode_erc20_approve');
    encodeFundCalls =
        lib.lookupFunction<_EncodeCalldataC, _EncodeCalldataDart>(
            'kms_encode_fund_calls');
    encodeTransferCalls =
        lib.lookupFunction<_EncodeCalldataC, _EncodeCalldataDart>(
            'kms_encode_transfer_calls');
    encodeRolloverCalls =
        lib.lookupFunction<_EncodeCalldataC, _EncodeCalldataDart>(
            'kms_encode_rollover_calls');
    encodeWithdrawCalls =
        lib.lookupFunction<_EncodeCalldataC, _EncodeCalldataDart>(
            'kms_encode_withdraw_calls');
    encodeRagequitCalls =
        lib.lookupFunction<_EncodeCalldataC, _EncodeCalldataDart>(
            'kms_encode_ragequit_calls');
  }

  (int, int) getAbiVersion() {
    final version = calloc<Uint32>(2);
    try {
      final status = _getAbiVersion(version, version + 1);
      if (status != KmsException.ok) {
        throw KmsException(status, 'Could not query the Krusty KMS native ABI');
      }
      return (version[0], version[1]);
    } finally {
      calloc.free(version);
    }
  }
}
