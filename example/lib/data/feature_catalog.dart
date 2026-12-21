import 'package:example/data/dto/model/feature_model.dart';
import 'package:example/domain/runner/aes_runner.dart';
import 'package:example/examples/ec_example.dart';
import 'package:example/domain/runner/ed25519_runner.dart';
import 'package:example/examples/hpke_example.dart';
import 'package:example/examples/rsa_example.dart';
import 'package:example/domain/runner/ecdh_runner.dart';

/// Everything the app shows. A new demo is one entry here.
const featureCatalog = [
  CategoryModel(
    title: 'AES',
    desc: 'Encrypt your own data',
    features: [
      FeatureModel(
        title: 'Software key',
        desc:
            'AES-256-GCM with a key held by the app, as Flow and Best practice',
        run: aesSoftwareRunner,
      ),
      FeatureModel(
        title: 'Key store key',
        desc:
            'AES-256-GCM with a key kept by the platform, as Flow and Best practice',
        run: aesHardwareKeyRunner,
      ),
    ],
  ),
  CategoryModel(
    title: 'RSA',
    desc: 'Encrypt and sign',
    features: [
      FeatureModel(
        title: 'Software key',
        desc: 'RSA-2048 with a key held by the app',
        run: rsaSoftwareExample,
      ),
      FeatureModel(
        title: 'Keystore key',
        desc: 'RSA-2048 with a key kept in Android Keystore',
        run: rsaKeyStoreExample,
      ),
    ],
  ),
  CategoryModel(
    title: 'Ed25519',
    desc: 'Sign and verify',
    features: [
      FeatureModel(
        title: 'Software key',
        desc: 'Signing with a key held by the app, as Flow and Best practice',
        run: ed25519SoftwareRunner,
      ),
      FeatureModel(
        title: 'Hardware key',
        desc:
            'Signing with a key kept by the platform, as Flow and Best practice',
        run: ed25519HardwareKeyRunner,
      ),
    ],
  ),
  CategoryModel(
    title: 'X25519',
    desc: 'Agree on a shared key',
    features: [
      FeatureModel(
        title: 'Software key',
        desc:
            'Key agreement with keys held by the app, as Flow and Best practice',
        run: ecdhX25519SoftwareRunner,
      ),
      FeatureModel(
        title: 'Android Keystore key',
        desc: 'Key agreement in Android Keystore (Android 13+, not on iOS)',
        run: ecdhX25519AndroidKeyStoreRunner,
      ),
    ],
  ),
  CategoryModel(
    title: 'P-256 key agreement',
    desc: 'Agree on a shared key with a P-256 key',
    features: [
      FeatureModel(
        title: 'Software key',
        desc:
            'Key agreement with keys held by the app, as Flow and Best practice',
        run: ecdhP256SoftwareRunner,
      ),
      FeatureModel(
        title: 'Hardware key',
        desc: 'Key agreement with a key kept by secure hardware',
        run: ecdhP256HardwareKeyRunner,
      ),
    ],
  ),
  CategoryModel(
    title: 'EC P-256 signing',
    desc: 'Sign and verify',
    features: [
      FeatureModel(
        title: 'Software key',
        desc: 'Keys held by the app',
        run: ecSoftwareExample,
      ),
      FeatureModel(
        title: 'Keystore key',
        desc: 'Sign in Android Keystore',
        run: ecKeyStoreExample,
      ),
    ],
  ),
  CategoryModel(
    title: 'HPKE',
    desc: 'Encrypt to a public key',
    features: [
      FeatureModel(
        title: 'Full flow, step by step',
        desc: 'Shared secret, AES key, encryption',
        run: hpkeFullFlowExample,
      ),
      FeatureModel(
        title: 'X25519',
        desc: 'One call, on every platform',
        run: hpkeX25519Example,
      ),
      FeatureModel(
        title: 'X-Wing',
        desc: 'Post-quantum, on recent Android versions',
        run: hpkeXWingExample,
      ),
    ],
  ),
];
