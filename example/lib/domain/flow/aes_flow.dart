import 'dart:typed_data';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/domain/contract/aes_contract.dart';

/// The order of steps for a software key: generate, seal, open, rotate.
///
/// The app keeps the keys. A real app stores them safely, for example wrapped
/// by a key kept by the platform.
class AesSoftwareFlow {
  final CryptoVaultAes _aes;
  final Map<int, Uint8List> _keys = {};
  int _activeKeyId = 0;

  AesSoftwareFlow(this._aes);

  int get activeKeyId => _activeKeyId;

  /// Makes the first key, or a new key after the old ones. Old keys stay in
  /// the map so that old payloads still open. Re-encrypt them, then drop the
  /// old key.
  int rotate() {
    _activeKeyId =
        _activeKeyId == 0 ? AesContract.firstKeyId : _activeKeyId + 1;
    _keys[_activeKeyId] = _aes.generateKey();
    return _activeKeyId;
  }

  Future<Uint8List> seal({
    required String recordId,
    required Uint8List plainText,
  }) async {
    AesContract.checkSize(plainText);
    final sealed = await _aes.encrypt(
      key: _keys[_activeKeyId]!,
      plainText: plainText,
      aad: AesContract.aad(
        flow: 'software',
        keyId: _activeKeyId,
        recordId: recordId,
      ),
    );
    return AesContract.pack(keyId: _activeKeyId, sealed: sealed);
  }

  Future<Uint8List> open({
    required String recordId,
    required Uint8List payload,
  }) async {
    final parts = AesContract.unpack(payload, isKnownKey: _keys.containsKey);
    return _aes.decrypt(
      key: _keys[parts.keyId]!,
      payload: parts.sealed,
      aad: AesContract.aad(
        flow: 'software',
        keyId: parts.keyId,
        recordId: recordId,
      ),
    );
  }
}
