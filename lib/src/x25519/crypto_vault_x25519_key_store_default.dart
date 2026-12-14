import 'dart:typed_data';

import 'package:crypto_vault/src/platform/crypto_vault_platform_call.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';
import 'package:crypto_vault/src/x25519/crypto_vault_x25519_key_store.dart';

class CryptoVaultX25519KeyStoreDefault implements CryptoVaultX25519KeyStore {
  final X25519KeyStoreHostApi _api;

  CryptoVaultX25519KeyStoreDefault({X25519KeyStoreHostApi? api})
      : _api = api ?? X25519KeyStoreHostApi();

  @override
  Future<Uint8List> generateKey(
    String alias, {
    int? userAuthenticationValiditySeconds,
  }) {
    return platformCall(
      () => _api.generateKey(alias, userAuthenticationValiditySeconds),
    );
  }

  @override
  Future<Uint8List> getPublicKey(String alias) =>
      platformCall(() => _api.getPublicKey(alias));

  @override
  Future<Uint8List> deriveAesKey({
    required String alias,
    required Uint8List peerPublicKey,
    required Uint8List info,
    Uint8List? salt,
  }) {
    return platformCall(
      () => _api.deriveAesKey(
        alias,
        peerPublicKey,
        info,
        salt ?? Uint8List(0),
      ),
    );
  }

  @override
  Future<bool> isKeyExist(String alias) =>
      platformCall(() => _api.isKeyExist(alias));

  @override
  Future<void> deleteKey(String alias) =>
      platformCall(() => _api.deleteKey(alias));
}
