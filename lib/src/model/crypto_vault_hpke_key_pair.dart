import 'dart:typed_data';

import 'package:crypto_vault/src/config/crypto_vault_hpke_suite.dart';
import 'package:meta/meta.dart';

/// The key pair of the party that decrypts an HPKE message. Share
/// [publicKeyBytes] and keep the pair for `CryptoVaultHpke.decrypt`.
///
/// The private key is not readable. On iOS it lives inside the Swift library and
/// opens one message. On Android the key bytes stay inside this object, because
/// the Kotlin library gives them to the caller. A pair is a one-time key for one
/// exchange on both platforms: Android does not stop a second `decrypt`, iOS
/// does.
///
/// A pair exists in memory only. It cannot be stored, and an app restart ends the
/// exchange. Call [dispose] when the exchange is over, also when no message
/// arrived. Dart cannot erase every copy of key bytes, so keep the pair for as
/// short a time as you can.
class CryptoVaultHpkeKeyPair {
  /// The suite this pair belongs to. `decrypt` uses it.
  final CryptoVaultHpkeSuite suite;

  /// The public key to give to the party that encrypts.
  final Uint8List publicKeyBytes;

  final Uint8List? _privateKey;
  final String? _handle;
  final Future<void> Function(CryptoVaultHpkeKeyPair pair) _release;
  bool _disposed = false;

  /// For the plugin only. An app gets its pairs from `CryptoVaultHpke.generateKey`.
  @internal
  CryptoVaultHpkeKeyPair.internal({
    required this.suite,
    required this.publicKeyBytes,
    required Uint8List? privateKey,
    required String? handle,
    required Future<void> Function(CryptoVaultHpkeKeyPair pair) release,
  })  : _privateKey = privateKey,
        _handle = handle,
        _release = release;

  /// The Android private key bytes, or null on iOS.
  @internal
  Uint8List? get internalPrivateKey => _privateKey;

  /// The iOS handle, or null on Android.
  @internal
  String? get internalHandle => _handle;

  /// Drops the pair: zeroes the key bytes Dart holds and tells the native side to
  /// forget the key. Safe to call more than once. A pair cannot decrypt after
  /// this call.
  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;
    _privateKey?.fillRange(0, _privateKey.length, 0);
    await _release(this);
  }
}
