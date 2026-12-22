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

/// The order of steps for a key kept by the platform: generate, seal, open,
/// rotate, delete. One alias holds one key, so a rotation takes a new alias.
class AesHardwareKeyFlow {
  final CryptoVaultAesHardwareKey _keyStore;
  final String _aliasPrefix;
  final Set<int> _keyIds = {};
  int _activeKeyId = 0;

  AesHardwareKeyFlow(this._keyStore, {required String aliasPrefix})
      : _aliasPrefix = aliasPrefix;

  int get activeKeyId => _activeKeyId;

  String _alias(int keyId) => '$_aliasPrefix.$keyId';

  /// Generates the next key. The old key stays, so old payloads still open.
  Future<int> rotate() async {
    final next = _activeKeyId == 0 ? AesContract.firstKeyId : _activeKeyId + 1;
    await _keyStore.generateKey(
      _alias(next),
      options: const CryptoVaultAesKeyOptions(
      android: AesContract.androidOptions,
      ios: AesContract.iosOptions,
    ),
    );
    _keyIds.add(next);
    _activeKeyId = next;
    return next;
  }

  Future<Uint8List> seal({
    required String recordId,
    required Uint8List plainText,
  }) async {
    AesContract.checkSize(plainText);
    final sealed = await _keyStore.encrypt(
      alias: _alias(_activeKeyId),
      plainText: plainText,
      aad: AesContract.aad(
        flow: 'keystore',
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
    final parts = AesContract.unpack(payload, isKnownKey: _keyIds.contains);
    return _keyStore.decrypt(
      alias: _alias(parts.keyId),
      payload: parts.sealed,
      aad: AesContract.aad(
        flow: 'keystore',
        keyId: parts.keyId,
        recordId: recordId,
      ),
    );
  }

  /// Deletes every key of this flow. Data they protected can never be opened.
  Future<void> deleteAll() async {
    for (final keyId in _keyIds) {
      await _keyStore.deleteKey(_alias(keyId));
    }
    _keyIds.clear();
  }
}
