import 'dart:typed_data';

import 'package:crypto_vault/src/aes/crypto_vault_aes_key_store.dart';
import 'package:crypto_vault/src/platform/crypto_vault_platform_call.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';
import 'package:crypto_vault/src/aes/crypto_vault_aes_key_options.dart';
import 'package:crypto_vault/src/aes/crypto_vault_encrypted_data.dart';
import 'package:crypto_vault/src/aes/crypto_vault_aes_mode.dart';

class CryptoVaultAesKeyStoreDefault implements CryptoVaultAesKeyStore {
  final AesKeyStoreHostApi _api;

  CryptoVaultAesKeyStoreDefault({AesKeyStoreHostApi? api})
      : _api = api ?? AesKeyStoreHostApi();

  @override
  Future<void> generateKey(
    String alias, {
    CryptoVaultAesKeyOptions options = const CryptoVaultAesKeyOptions(),
  }) {
    return platformCall(
      () => _api.generateKey(
        alias,
        AesKeyOptionsMessage(
          keySize: options.keySize,
          mode: _mode(options.mode),
          strongBoxBacked: options.strongBoxBacked,
          userAuthenticationValiditySeconds:
              options.userAuthenticationValiditySeconds,
        ),
      ),
    );
  }

  @override
  Future<CryptoVaultEncryptedData> encrypt({
    required String alias,
    required Uint8List plainText,
    CryptoVaultAesMode mode = CryptoVaultAesMode.gcm,
  }) {
    return platformCall(() async {
      final result = await _api.encrypt(alias, plainText, _mode(mode));
      return CryptoVaultEncryptedData(
        encryptedBytes: result.encryptedBytes,
        ivBytes: result.ivBytes,
      );
    });
  }

  @override
  Future<Uint8List> decrypt({
    required String alias,
    required Uint8List encrypted,
    required Uint8List iv,
    CryptoVaultAesMode mode = CryptoVaultAesMode.gcm,
  }) {
    return platformCall(
      () => _api.decrypt(alias, encrypted, iv, _mode(mode)),
    );
  }

  @override
  Future<bool> isKeyExist(String alias) =>
      platformCall(() => _api.isKeyExist(alias));

  @override
  Future<void> deleteKey(String alias) =>
      platformCall(() => _api.deleteKey(alias));

  AesModeMessage _mode(CryptoVaultAesMode mode) => switch (mode) {
        CryptoVaultAesMode.gcm => AesModeMessage.gcm,
        CryptoVaultAesMode.cbc => AesModeMessage.cbc,
      };
}
