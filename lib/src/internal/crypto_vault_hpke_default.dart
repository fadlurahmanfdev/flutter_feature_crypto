import 'dart:typed_data';

import 'package:crypto_vault/src/api/unknown/crypto_vault_hpke.dart';
import 'package:crypto_vault/src/config/crypto_vault_hpke_suite.dart';
import 'package:crypto_vault/src/model/crypto_vault_hpke_key_pair.dart';
import 'package:crypto_vault/src/platform/crypto_vault_platform_call.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';

class CryptoVaultHpkeDefault implements CryptoVaultHpke {
  final HpkeHostApi _api;

  CryptoVaultHpkeDefault({HpkeHostApi? api}) : _api = api ?? HpkeHostApi();

  @override
  Future<bool> isSupported(CryptoVaultHpkeSuite suite) =>
      platformCall(() => _api.isSupported(_message(suite)));

  @override
  Future<CryptoVaultHpkeKeyPair> generateKey({
    CryptoVaultHpkeSuite suite = CryptoVaultHpkeSuite.x25519,
  }) async {
    final key = await platformCall(() => _api.generateKey(_message(suite)));
    final privateKey = key.privateKey;
    return CryptoVaultHpkeKeyPair.internal(
      suite: suite,
      publicKeyBytes: key.publicKey,
      // The channel gives a view that cannot be changed. The pair keeps a copy
      // that `dispose` can zero.
      privateKey: privateKey == null ? null : Uint8List.fromList(privateKey),
      handle: key.handle,
      release: (pair) => platformCall(() => _api.releaseKey(_keyMessage(pair))),
    );
  }

  @override
  Future<Uint8List> encrypt({
    required Uint8List recipientPublicKey,
    required Uint8List plainText,
    required Uint8List info,
    CryptoVaultHpkeSuite suite = CryptoVaultHpkeSuite.x25519,
  }) =>
      platformCall(
        () => _api.encrypt(recipientPublicKey, plainText, info, _message(suite)),
      );

  @override
  Future<Uint8List> decrypt({
    required CryptoVaultHpkeKeyPair keyPair,
    required Uint8List encrypted,
    required Uint8List info,
  }) =>
      platformCall(() => _api.decrypt(_keyMessage(keyPair), encrypted, info));

  HpkeSuiteMessage _message(CryptoVaultHpkeSuite suite) => switch (suite) {
        CryptoVaultHpkeSuite.x25519 => HpkeSuiteMessage.x25519,
        CryptoVaultHpkeSuite.xWing => HpkeSuiteMessage.xWing,
      };

  HpkeKeyMessage _keyMessage(CryptoVaultHpkeKeyPair pair) => HpkeKeyMessage(
        suite: _message(pair.suite),
        publicKey: pair.publicKeyBytes,
        privateKey: pair.internalPrivateKey,
        handle: pair.internalHandle,
      );
}
