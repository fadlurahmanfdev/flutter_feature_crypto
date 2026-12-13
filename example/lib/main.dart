import 'dart:developer';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/feature_model.dart';
import 'package:example/examples/aes_example.dart';
import 'package:example/examples/rsa_example.dart';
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
      title: 'RSA, software key',
      desc: 'RSA-2048 encrypt and sign with a key held by the app',
      key: 'RSA',
    ),
    FeatureModel(
      title: 'RSA, key store key',
      desc: 'RSA-2048 encrypt and sign with a key kept in Android Keystore',
      key: 'RSA_KEYSTORE',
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
    cryptoVaultEd25519 = CryptoVaultEd25519();
    cryptoVaultEc = CryptoVaultEc();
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
                  await _showResult(feature.title, aesSoftwareExample);
                  break;
                case 'AES_KEYSTORE':
                  await _showResult(feature.title, aesKeyStoreExample);
                  break;
                case 'RSA':
                  await _showResult(feature.title, rsaSoftwareExample);
                  break;
                case 'RSA_KEYSTORE':
                  await _showResult(feature.title, rsaKeyStoreExample);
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
