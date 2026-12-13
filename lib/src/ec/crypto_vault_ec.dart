import 'package:crypto_vault/src/ec/crypto_vault_ec_default.dart';
import 'package:crypto_vault/src/common/crypto_key.dart';

/// Elliptic-curve key exchange (X25519) API.
abstract class CryptoVaultEc {
  factory CryptoVaultEc() = CryptoVaultEcDefault;

  Future<CryptoKey> generateKeyPair({String? curve});

  Future<String> generateSharedSecret({
    required String encodedPrivateKey,
    required String peerEncodedPublicKey,
  });
}
