import 'dart:typed_data';

import 'package:crypto_vault/src/ec/crypto_vault_ec_key_options.dart';
import 'package:crypto_vault/src/ec/crypto_vault_ec_key_store.dart';
import 'package:crypto_vault/src/platform/crypto_vault_platform_call.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';

class CryptoVaultEcKeyStoreDefault implements CryptoVaultEcKeyStore {
  final EcKeyStoreHostApi _api;

  CryptoVaultEcKeyStoreDefault({EcKeyStoreHostApi? api})
      : _api = api ?? EcKeyStoreHostApi();

  @override
  Future<Uint8List> generateKey(
    String alias, {
    CryptoVaultEcKeyOptions options = const CryptoVaultEcKeyOptions(),
  }) {
    return platformCall(
      () => _api.generateKey(
        alias,
        options.strongBoxBacked,
        options.userAuthenticationValiditySeconds,
      ),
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
