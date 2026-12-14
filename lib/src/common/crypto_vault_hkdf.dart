import 'dart:typed_data';

import 'package:crypto_vault/src/core/crypto_vault_error_code.dart';
import 'package:crypto_vault/src/core/crypto_vault_exception.dart';
import 'package:pointycastle/export.dart';

const _hashLength = 32;

/// HKDF-SHA256 (RFC 5869), internal to the package.
Uint8List hkdfSha256({
  required Uint8List inputKey,
  required Uint8List info,
  Uint8List? salt,
  int length = _hashLength,
}) {
  return hkdfExpand(hkdfExtract(salt ?? Uint8List(0), inputKey), info, length);
}

Uint8List hkdfExtract(Uint8List salt, Uint8List inputKey) {
  // An absent salt is a string of zeros of the hash length.
  return _hmac(salt.isEmpty ? Uint8List(_hashLength) : salt, inputKey);
}

Uint8List hkdfExpand(Uint8List pseudoRandomKey, Uint8List info, int length) {
  final output = BytesBuilder();
  var block = Uint8List(0);
  for (var counter = 1; output.length < length; counter++) {
    block = _hmac(
      pseudoRandomKey,
      Uint8List.fromList([...block, ...info, counter]),
    );
    output.add(block);
  }
  return output.toBytes().sublist(0, length);
}

/// `info` says what a derived key is for, so it is never optional.
void requireInfo(Uint8List info) {
  if (info.isEmpty) {
    throw const CryptoVaultException(
      code: CryptoVaultErrorCode.invalidArgument,
      message: 'info must not be empty',
    );
  }
}

Uint8List _hmac(Uint8List key, Uint8List data) {
  final hmac = HMac(SHA256Digest(), 64)..init(KeyParameter(key));
  return hmac.process(data);
}
