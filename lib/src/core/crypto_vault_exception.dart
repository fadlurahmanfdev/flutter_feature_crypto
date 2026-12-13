import 'package:crypto_vault/src/core/crypto_vault_error_code.dart';

class CryptoVaultException implements Exception {
  final CryptoVaultErrorCode code;
  final String message;
  final String? trace;

  const CryptoVaultException({
    required this.code,
    required this.message,
    this.trace,
  });

  @override
  String toString() {
    final t = trace;
    if (t == null || t.isEmpty) {
      return 'CryptoVaultException(${code.name}): $message';
    }
    return 'CryptoVaultException(${code.name}): $message\nTrace:\n$t';
  }
}
