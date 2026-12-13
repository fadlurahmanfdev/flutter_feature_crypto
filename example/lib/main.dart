import 'dart:convert';
import 'dart:developer';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/feature_model.dart';
import 'package:example/presentation/widget/feature_widget.dart';
import 'package:flutter/material.dart';

void main() {
  // Enable this if you want nullable-returning APIs to throw CryptoVaultException
  // instead of returning null/false. Useful during development and debugging.
  CryptoVaultConfig.throwOnError = true;

  runApp(const MyApp());
}

class MyApp extends StatefulWidget {
  const MyApp({super.key});

  @override
  State<MyApp> createState() => _MyAppState();
}

class _MyAppState extends State<MyApp> {
  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Crypto Vault Demo',
      theme: ThemeData(
        colorScheme: ColorScheme.fromSeed(seedColor: Colors.deepPurple),
        useMaterial3: true,
      ),
      home: const MyHomePage(title: 'Crypto Vault'),
    );
  }
}

class MyHomePage extends StatefulWidget {
  const MyHomePage({super.key, required this.title});
  final String title;

  @override
  State<MyHomePage> createState() => _MyHomePageState();
}

class _MyHomePageState extends State<MyHomePage> {
  late CryptoVaultAes cryptoVaultAes;
  late CryptoVaultAesKeyStore cryptoVaultAesKeyStore;
  late CryptoVaultRsa cryptoVaultRsa;
  late CryptoVaultEd25519 cryptoVaultEd25519;
  late CryptoVaultEc cryptoVaultEc;
  List<FeatureModel> features = [
    FeatureModel(
      title: 'AES, software key',
      desc: 'AES-256-GCM with a key held by the app',
      key: 'AES',
    ),
    FeatureModel(
      title: 'AES, key store key',
      desc: 'AES-256-GCM with a key kept in Android Keystore',
      key: 'AES_KEYSTORE',
    ),
    FeatureModel(
      title: 'RSA Encryption',
      desc: 'RSA Encryption And Decryption',
      key: 'RSA',
    ),
    FeatureModel(
      title: 'ED25519 Encryption',
      desc: 'ED25519 Encryption And Decryption',
      key: 'ED25519',
    ),
    FeatureModel(
      title: 'Key Exchange ECDH',
      desc: 'Key Exchange ECDH',
      key: 'KEY_EXCHANGE_ECDH',
    ),
  ];

  @override
  void initState() {
    super.initState();
    cryptoVaultAes = CryptoVaultAes();
    cryptoVaultAesKeyStore = CryptoVaultAesKeyStore();
    cryptoVaultRsa = CryptoVaultRsa();
    cryptoVaultEd25519 = CryptoVaultEd25519();
    cryptoVaultEc = CryptoVaultEc();
  }

  Future<String> _aesSoftwareExample() async {
    final key = cryptoVaultAes.generateKey();
    final encrypted = await cryptoVaultAes.encrypt(
      key: key,
      plainText: utf8.encode('Passw0rd!'),
    );
    final decrypted = await cryptoVaultAes.decrypt(
      key: key,
      encrypted: encrypted.encryptedBytes,
      iv: encrypted.ivBytes,
    );
    return 'Encrypted: ${base64.encode(encrypted.encryptedBytes)}\n'
        'Decrypted: ${utf8.decode(decrypted)}';
  }

  Future<String> _aesKeyStoreExample() async {
    const alias = 'example.aes';
    if (!await cryptoVaultAesKeyStore.isKeyExist(alias)) {
      await cryptoVaultAesKeyStore.generateKey(alias);
    }
    final encrypted = await cryptoVaultAesKeyStore.encrypt(
      alias: alias,
      plainText: utf8.encode('Passw0rd!'),
    );
    final decrypted = await cryptoVaultAesKeyStore.decrypt(
      alias: alias,
      encrypted: encrypted.encryptedBytes,
      iv: encrypted.ivBytes,
    );
    return 'Encrypted: ${base64.encode(encrypted.encryptedBytes)}\n'
        'Decrypted: ${utf8.decode(decrypted)}';
  }

  Future<void> _showResult(
    String title,
    Future<String> Function() example,
  ) async {
    String result;
    try {
      result = await example();
    } on CryptoVaultException catch (e) {
      result = e.toString();
    } on UnimplementedError catch (e) {
      result = 'Not implemented: ${e.message}';
    }
    log(result);
    if (!mounted) return;
    await showDialog<void>(
      context: context,
      builder: (_) => AlertDialog(title: Text(title), content: Text(result)),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Cryptography')),
      body: ListView.builder(
        padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 10),
        itemCount: features.length,
        itemBuilder: (_, index) {
          final feature = features[index];
          return GestureDetector(
            onTap: () async {
              switch (feature.key) {
                case 'AES':
                  await _showResult(feature.title, _aesSoftwareExample);
                  break;
                case 'AES_KEYSTORE':
                  await _showResult(feature.title, _aesKeyStoreExample);
                  break;
                case 'RSA':
                  try {
                    const plainText = 'Passw0rd!';
                    log('PLAIN TEXT: $plainText');
                    final key = cryptoVaultRsa.generateKey();
                    log('RSA PRIVATE KEY: ${key.privateKey}');
                    log('RSA PUBLIC KEY: ${key.publicKey}');
                    final encrypted = cryptoVaultRsa.encrypt(
                      encodedPublicKey: key.publicKey,
                      plainText: plainText,
                      encoding: CryptoVaultRsaEncoding.pkcs1,
                      digest: CryptoVaultRsaDigest.sha256,
                    );
                    log('ENCRYPTED TEXT: $encrypted');
                    if (encrypted != null) {
                      final decrypted = cryptoVaultRsa.decrypt(
                        encodedPrivateKey: key.privateKey,
                        encryptedText: encrypted,
                        encoding: CryptoVaultRsaEncoding.pkcs1,
                        digest: CryptoVaultRsaDigest.sha256,
                      );
                      log('DECRYPTED TEXT: $decrypted');
                    }

                    final signature = cryptoVaultRsa.generateSignature(
                      encodedPrivateKey: key.privateKey,
                      plainText: plainText,
                    );
                    log('SIGNATURE: $signature');
                    if (signature != null) {
                      final isSignatureVerified =
                          cryptoVaultRsa.verifySignature(
                        encodedPublicKey: key.publicKey,
                        encodedSignature: signature,
                        plainText: plainText,
                      );
                      log('IS SIGNATURE VERIFIED: $isSignatureVerified');
                    }
                  } on CryptoVaultException catch (e) {
                    log(e.toString());
                  }
                  break;
                case 'ED25519':
                  try {
                    const plainText = 'Passw0rd!';
                    log('PLAIN TEXT: $plainText');
                    final key = cryptoVaultEd25519.generateKey();
                    log('PRIVATE KEY: ${key.privateKey}');
                    log('PUBLIC KEY: ${key.publicKey}');
                    final signature = cryptoVaultEd25519.generateSignature(
                      encodedPrivateKey: key.privateKey,
                      plainText: plainText,
                    );
                    log('SIGNATURE: $signature');
                    if (signature != null) {
                      final isSignatureVerified =
                          cryptoVaultEd25519.verifySignature(
                        encodedPublicKey: key.publicKey,
                        encodedSignature: signature,
                        plainText: plainText,
                      );
                      log('IS SIGNATURE VERIFIED: $isSignatureVerified');
                    }
                  } on CryptoVaultException catch (e) {
                    log(e.toString());
                  }
                  break;
                case 'KEY_EXCHANGE_ECDH':
                  try {
                    final bobKeyPair = await cryptoVaultEc.generateKeyPair();
                    log('BOB PRIVATE KEY: ${bobKeyPair.privateKey}');
                    log('BOB PUBLIC KEY: ${bobKeyPair.publicKey}');
                    final aliceKeyPair = await cryptoVaultEc.generateKeyPair();
                    log('ALICE PRIVATE KEY: ${aliceKeyPair.privateKey}');
                    log('ALICE PUBLIC KEY: ${aliceKeyPair.publicKey}');
                    final agreement = await cryptoVaultEc.generateSharedSecret(
                      encodedPrivateKey: bobKeyPair.privateKey,
                      peerEncodedPublicKey: aliceKeyPair.publicKey,
                    );
                    log('AGREEMENT: $agreement');
                  } on CryptoVaultException catch (e) {
                    log(e.toString());
                  }
                  break;
              }
            },
            child: ItemFeatureWidget(feature: feature),
          );
        },
      ),
    );
  }
}
