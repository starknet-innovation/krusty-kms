import 'dart:ffi';
import 'dart:io';

import '../exceptions.dart';

/// ABI major version of `kms.h` that these bindings were written against.
const int kmsAbiVersionMajor = 3;

/// Throws unless [libraryMajor] is the ABI major these bindings target.
///
/// Struct layouts and by-value arguments differ across majors, so the
/// wrapper refuses a mismatched library before making any other call.
void ensureAbiMajor(int libraryMajor) {
  if (libraryMajor != kmsAbiVersionMajor) {
    throw KmsException(
        KmsException.errInternal,
        'libkms ABI major $libraryMajor does not match the major '
        '$kmsAbiVersionMajor these bindings target');
  }
}

DynamicLibrary loadKmsLibrary() {
  final envPath =
      Platform.environment['KMS_LIB_PATH'] ?? Platform.environment['VOLTAIRE_LIB_PATH'];

  if (envPath != null && envPath.isNotEmpty) {
    return DynamicLibrary.open(envPath);
  }

  final String name;
  if (Platform.isMacOS) {
    name = 'libkms.dylib';
  } else if (Platform.isWindows) {
    name = 'kms.dll';
  } else {
    name = 'libkms.so';
  }

  try {
    return DynamicLibrary.open(name);
  } on ArgumentError {
    throw KmsException(-10, 'Could not locate $name; set KMS_LIB_PATH');
  }
}
