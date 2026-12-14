import 'dart:developer';

import 'package:crypto_vault/crypto_vault.dart';
import 'package:example/data/dto/model/feature_model.dart';
import 'package:example/examples/aes_example.dart';
import 'package:example/examples/ec_example.dart';
import 'package:example/examples/ed25519_example.dart';
import 'package:example/examples/hpke_example.dart';
import 'package:example/examples/rsa_example.dart';
import 'package:example/examples/x25519_example.dart';
import 'package:example/presentation/widget/feature_widget.dart';
import 'package:flutter/material.dart';

void main() {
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
      title: 'Ed25519, software key',
      desc: 'Ed25519 signing with a key held by the app',
      key: 'ED25519',
    ),
    FeatureModel(
      title: 'Ed25519, key store key',
      desc: 'Ed25519 signing in Android Keystore (Android 13+)',
      key: 'ED25519_KEYSTORE',
    ),
    FeatureModel(
      title: 'X25519, software key',
      desc: 'Key agreement with keys held by the app',
      key: 'X25519',
    ),
    FeatureModel(
      title: 'X25519, key store key',
      desc: 'Key agreement in Android Keystore (Android 13+)',
      key: 'X25519_KEYSTORE',
    ),
    FeatureModel(
      title: 'EC P-256, software key',
      desc: 'Sign, encrypt and agree with keys held by the app',
      key: 'EC',
    ),
    FeatureModel(
      title: 'EC P-256, key store key',
      desc: 'Sign and agree in Android Keystore',
      key: 'EC_KEYSTORE',
    ),
    FeatureModel(
      title: 'HPKE, full flow',
      desc: 'Step by step: shared secret, AES key, encryption',
      key: 'HPKE_FLOW',
    ),
    FeatureModel(
      title: 'HPKE',
      desc: 'Encrypt to a public key in one call',
      key: 'HPKE',
    ),
  ];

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
      builder: (_) => AlertDialog(
          title: Text(title),
          content: SingleChildScrollView(child: Text(result))),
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
                  await _showResult(feature.title, ed25519SoftwareExample);
                  break;
                case 'ED25519_KEYSTORE':
                  await _showResult(feature.title, ed25519KeyStoreExample);
                  break;
                case 'X25519':
                  await _showResult(feature.title, x25519SoftwareExample);
                  break;
                case 'X25519_KEYSTORE':
                  await _showResult(feature.title, x25519KeyStoreExample);
                  break;
                case 'EC':
                  await _showResult(feature.title, ecSoftwareExample);
                  break;
                case 'EC_KEYSTORE':
                  await _showResult(feature.title, ecKeyStoreExample);
                  break;
                case 'HPKE_FLOW':
                  await _showResult(feature.title, hpkeFullFlowExample);
                  break;
                case 'HPKE':
                  await _showResult(feature.title, hpkeExample);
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
