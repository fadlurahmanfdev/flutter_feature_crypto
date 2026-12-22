import 'dart:typed_data';

import 'package:crypto_vault/src/platform/crypto_vault_platform_call.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';
import 'package:crypto_vault/src/api/unknown/crypto_vault_rsa_encryption_padding.dart';
import 'package:crypto_vault/src/api/unknown/crypto_vault_rsa_key_options.dart';
import 'package:crypto_vault/src/api/unknown/crypto_vault_rsa_key_store.dart';
import 'package:crypto_vault/src/api/unknown/crypto_vault_rsa_signature_padding.dart';

class CryptoVaultRsaKeyStoreDefault implements CryptoVaultRsaKeyStore {
  final RsaKeyStoreHostApi _api;

  CryptoVaultRsaKeyStoreDefault({RsaKeyStoreHostApi? api})
      : _api = api ?? RsaKeyStoreHostApi();

  @override
  Future<Uint8List> generateKey(
    String alias, {
    CryptoVaultRsaKeyOptions options = const CryptoVaultRsaKeyOptions(),
  }) {
    return platformCall(
      () => _api.generateKey(
        alias,
        RsaKeyOptionsMessage(
          keySize: options.keySize,
          encryptionPadding: _encryption(options.encryptionPadding),
          signaturePadding: _signature(options.signaturePadding),
          strongBoxBacked: options.strongBoxBacked,
          userAuthenticationValiditySeconds:
              options.userAuthenticationValiditySeconds,
        ),
      ),
    );
  }

  @override
  Future<Uint8List> getPublicKey(String alias) =>
      platformCall(() => _api.getPublicKey(alias));

  @override
  Future<Uint8List> encrypt({
    required String alias,
    required Uint8List plainText,
    CryptoVaultRsaEncryptionPadding padding =
        CryptoVaultRsaEncryptionPadding.oaepSha256,
  }) {
    return platformCall(
      () => _api.encrypt(alias, plainText, _encryption(padding)),
    );
  }

  @override
  Future<Uint8List> decrypt({
    required String alias,
    required Uint8List encrypted,
    CryptoVaultRsaEncryptionPadding padding =
        CryptoVaultRsaEncryptionPadding.oaepSha256,
  }) {
    return platformCall(
      () => _api.decrypt(alias, encrypted, _encryption(padding)),
    );
  }

  @override
  Future<Uint8List> sign({
    required String alias,
    required Uint8List data,
    CryptoVaultRsaSignaturePadding padding = CryptoVaultRsaSignaturePadding.pss,
  }) {
    return platformCall(() => _api.sign(alias, data, _signature(padding)));
  }

  @override
  Future<bool> verify({
    required String alias,
    required Uint8List data,
    required Uint8List signature,
    CryptoVaultRsaSignaturePadding padding = CryptoVaultRsaSignaturePadding.pss,
  }) {
    return platformCall(
      () => _api.verify(alias, data, signature, _signature(padding)),
    );
  }

  @override
  Future<bool> isKeyExist(String alias) =>
      platformCall(() => _api.isKeyExist(alias));

  @override
  Future<void> deleteKey(String alias) =>
      platformCall(() => _api.deleteKey(alias));

  RsaEncryptionPaddingMessage _encryption(
    CryptoVaultRsaEncryptionPadding padding,
  ) =>
      switch (padding) {
        CryptoVaultRsaEncryptionPadding.oaepSha256 =>
          RsaEncryptionPaddingMessage.oaepSha256,
        CryptoVaultRsaEncryptionPadding.pkcs1 =>
          RsaEncryptionPaddingMessage.pkcs1,
      };

  RsaSignaturePaddingMessage _signature(
    CryptoVaultRsaSignaturePadding padding,
  ) =>
      switch (padding) {
        CryptoVaultRsaSignaturePadding.pss => RsaSignaturePaddingMessage.pss,
        CryptoVaultRsaSignaturePadding.pkcs1 =>
          RsaSignaturePaddingMessage.pkcs1,
      };
}
