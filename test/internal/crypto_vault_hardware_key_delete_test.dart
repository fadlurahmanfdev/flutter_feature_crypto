import 'package:crypto_vault/src/internal/crypto_vault_key_manager_default.dart';
import 'package:crypto_vault/src/platform/messages.g.dart';
import 'package:flutter_test/flutter_test.dart';

class FakeKeyManagerApi extends Fake implements KeyManagerHostApi {
  final calls = <List<String?>>[];

  @override
  Future<void> deleteKey(String identifier, String? iosService) async =>
      calls.add([identifier, iosService]);
}

void main() {
  test('deleteKey sends the identifier, and a service only when given',
      () async {
    final api = FakeKeyManagerApi();
    final keyManager = CryptoVaultKeyManagerDefault(api: api);

    await keyManager.deleteKey('a');
    await keyManager.deleteKey('b', iosService: 's');

    expect(api.calls, [
      ['a', null],
      ['b', 's'],
    ]);
  });
}
