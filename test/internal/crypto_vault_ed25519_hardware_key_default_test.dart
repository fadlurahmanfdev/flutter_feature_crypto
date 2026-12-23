import 'package:crypto_vault/crypto_vault.dart';
import 'package:crypto_vault/src/internal/crypto_vault_ed25519_default.dart';
import 'package:crypto_vault/src/internal/crypto_vault_ed25519_hardware_key_default.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import '../crypto_vault_test_helpers.dart';

class FakeEd25519Api extends Fake implements Ed25519HardwareKeyHostApi {
  PlatformException? error;
  List<Object?> lastCall = [];

  Future<T> _answer<T>(List<Object?> call, T value) async {
    lastCall = call;
    final failure = error;
    if (failure != null) throw failure;
    return value;
  }

  Uint8List _bytes(int value) => Uint8List.fromList([value]);

  @override
  Future<Uint8List> generateKey(
    String identifier,
    String? iosService,
    Ed25519KeyOptionsMessage options,
  ) =>
      _answer(['generateKey', identifier, options], _bytes(1));

  @override
  Future<Uint8List> sign(
          String identifier, String? iosService, Uint8List data) =>
      _answer(['sign', identifier, data], _bytes(3));
}

void main() {
  final data = Uint8List.fromList([9]);
  late FakeEd25519Api api;
  late CryptoVaultEd25519HardwareKey hardwareKey;

  setUp(() {
    api = FakeEd25519Api();
    hardwareKey = CryptoVaultEd25519HardwareKeyDefault(api: api);
  });

  test('passes arguments and results through', () async {
    expect(await hardwareKey.generateKey('a'), [1]);
    expect(api.lastCall[1], 'a');
    expect(await hardwareKey.sign(identifier: 'a', data: data), [3]);
    expect(api.lastCall, ['sign', 'a', data]);
  });

  test('verify uses the software implementation', () async {
    final software = CryptoVaultEd25519Default();
    final keyPair = await software.generateKey();
    final signature = await software.sign(
      privateKey: keyPair.privateKeyBytes,
      data: data,
    );

    expect(
      await hardwareKey.verify(
        publicKey: keyPair.publicKeyBytes,
        data: data,
        signature: signature,
      ),
      true,
    );
    expect(
      await hardwareKey.verify(
        publicKey: keyPair.publicKeyBytes,
        data: Uint8List.fromList([1]),
        signature: signature,
      ),
      false,
    );
  });

  test('sends no Android value the app did not give', () async {
    await hardwareKey.generateKey('a');

    final options = api.lastCall[2]! as Ed25519KeyOptionsMessage;
    expect(options.android.unlockedDeviceRequired, isNull);
    expect(options.android.userAuthenticationValiditySeconds, isNull);
  });

  test('sends the Android values the app gave', () async {
    await hardwareKey.generateKey(
      'a',
      options: const CryptoVaultEd25519KeyOptions(
        android: CryptoVaultEd25519AndroidKeyOptions(
          unlockedDeviceRequired: true,
          userAuthenticationValiditySeconds: 30,
        ),
      ),
    );

    final options = api.lastCall[2]! as Ed25519KeyOptionsMessage;
    expect(options.android.unlockedDeviceRequired, true);
    expect(options.android.userAuthenticationValiditySeconds, 30);
  });

  test('maps every error code of the table', () async {
    const codes = {
      'KEY_NOT_FOUND': CryptoVaultErrorCode.keyNotFound,
      'KEY_ALREADY_EXISTS': CryptoVaultErrorCode.keyAlreadyExists,
      'KEY_PERMANENTLY_INVALIDATED':
          CryptoVaultErrorCode.keyPermanentlyInvalidated,
      'ALGORITHM_NOT_SUPPORTED': CryptoVaultErrorCode.algorithmNotSupported,
      'KEY_TYPE_MISMATCH': CryptoVaultErrorCode.keyTypeMismatch,
      'INVALID_ARGUMENT': CryptoVaultErrorCode.invalidArgument,
      'INVALID_KEY_ALIAS': CryptoVaultErrorCode.invalidKeyAlias,
      'USER_NOT_AUTHENTICATED': CryptoVaultErrorCode.userNotAuthenticated,
    };
    for (final entry in codes.entries) {
      api.error = PlatformException(code: entry.key);
      await expectLater(
        hardwareKey.sign(identifier: 'a', data: data),
        throwsCode(entry.value),
        reason: entry.key,
      );
    }
  });

  test('turns UNIMPLEMENTED into UnimplementedError', () async {
    api.error = PlatformException(code: 'UNIMPLEMENTED');

    await expectLater(
      hardwareKey.sign(identifier: 'a', data: data),
      throwsUnimplementedError,
    );
  });
}
