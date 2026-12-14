import 'dart:typed_data';

import 'package:crypto_vault/src/ed25519/crypto_vault_ed25519_key_store.dart';
import 'package:crypto_vault/src/platform/crypto_vault_platform_call.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';

class CryptoVaultEd25519KeyStoreDefault implements CryptoVaultEd25519KeyStore {
  final Ed25519KeyStoreHostApi _api;

  CryptoVaultEd25519KeyStoreDefault({Ed25519KeyStoreHostApi? api})
      : _api = api ?? Ed25519KeyStoreHostApi();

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
  Future<Uint8List> sign({required String alias, required Uint8List data}) =>
      platformCall(() => _api.sign(alias, data));

  @override
  Future<bool> verify({
    required String alias,
    required Uint8List data,
    required Uint8List signature,
  }) =>
      platformCall(() => _api.verify(alias, data, signature));

  @override
  Future<bool> isKeyExist(String alias) =>
      platformCall(() => _api.isKeyExist(alias));

  @override
  Future<void> deleteKey(String alias) =>
      platformCall(() => _api.deleteKey(alias));
}
