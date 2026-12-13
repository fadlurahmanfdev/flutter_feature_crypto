import 'package:crypto_vault/src/core/crypto_vault_error_code.dart';
import 'package:crypto_vault/src/core/crypto_vault_exception.dart';
import 'package:flutter/services.dart';

/// Runs a host API call and turns its [PlatformException] into a package error.
Future<T> platformCall<T>(Future<T> Function() call) async {
  try {
    return await call();
  } on PlatformException catch (error, stackTrace) {
    if (error.code == 'UNIMPLEMENTED') {
      throw UnimplementedError(error.message);
    }
    throw CryptoVaultException(
      code: _errorCode(error.code),
      message: error.message ?? error.code,
      trace: stackTrace.toString(),
    );
  }
}

/// The native side sends names such as `KEY_NOT_FOUND`.
CryptoVaultErrorCode _errorCode(String nativeCode) {
  final name = nativeCode.replaceAll('_', '').toLowerCase();
  return CryptoVaultErrorCode.values.firstWhere(
    (code) => code.name.toLowerCase() == name,
    orElse: () => CryptoVaultErrorCode.unknown,
  );
}
