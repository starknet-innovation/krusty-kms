import 'dart:ffi';

import '../exceptions.dart';

typedef _KeyC = Int32 Function(Pointer<Uint8>, Size, Pointer<Uint8>, Size,
    Uint32, Uint32, Pointer<Uint8>, Size, Pointer<Size>);
typedef L1KeyDart = int Function(Pointer<Uint8>, int, Pointer<Uint8>, int, int,
    int, Pointer<Uint8>, int, Pointer<Size>);
typedef _AddressC = Int32 Function(
    Uint32, Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Size>);
typedef L1AddressDart = int Function(
    int, Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Size>);
typedef _TransformC = Int32 Function(
    Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Size>);
typedef L1TransformDart = int Function(
    Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Size>);
typedef _SignC = Int32 Function(Pointer<Uint8>, Size, Pointer<Uint8>, Size,
    Uint32, Uint32, Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Size>);
typedef L1SignDart = int Function(Pointer<Uint8>, int, Pointer<Uint8>, int, int,
    int, Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Size>);
typedef _VerifyC = Int32 Function(
    Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Uint8>);
typedef L1VerifyDart = int Function(
    Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>);
typedef _AssembleC = Int32 Function(Pointer<Uint8>, Size, Pointer<Uint8>, Size,
    Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Size>);
typedef L1AssembleDart = int Function(Pointer<Uint8>, int, Pointer<Uint8>, int,
    Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Size>);

/// Loaded lazily so older ABI 3 libraries can still use the original API.
class L1Bindings {
  late final L1KeyDart publicKey;
  late final L1AddressDart address;
  late final L1TransformDart encodeDefinition;
  late final L1TransformDart encodeBody;
  late final L1TransformDart transactionHash;
  late final L1SignDart authorize;
  late final L1VerifyDart verify;
  late final L1AssembleDart encodeTransaction;

  L1Bindings(DynamicLibrary lib, (int, int) version) {
    if (version.$1 != 3 || version.$2 < 1) {
      throw const KmsException(KmsException.errInternal, 'L1 requires ABI 3.1');
    }
    publicKey = lib.lookupFunction<_KeyC, L1KeyDart>('kms_l1_public_key');
    address = lib.lookupFunction<_AddressC, L1AddressDart>('kms_l1_address');
    encodeDefinition = lib.lookupFunction<_TransformC, L1TransformDart>(
        'kms_l1_devnet_encode_definition');
    encodeBody = lib.lookupFunction<_TransformC, L1TransformDart>(
        'kms_l1_devnet_encode_body');
    transactionHash = lib.lookupFunction<_TransformC, L1TransformDart>(
        'kms_l1_devnet_transaction_hash');
    authorize =
        lib.lookupFunction<_SignC, L1SignDart>('kms_authorize_l1_transaction');
    verify = lib
        .lookupFunction<_VerifyC, L1VerifyDart>('kms_verify_l1_authorization');
    encodeTransaction = lib.lookupFunction<_AssembleC, L1AssembleDart>(
        'kms_l1_devnet_encode_transaction');
  }
}
