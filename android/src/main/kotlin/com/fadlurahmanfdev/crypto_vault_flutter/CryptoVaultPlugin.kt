package com.fadlurahmanfdev.crypto_vault_flutter

import io.flutter.embedding.engine.plugins.FlutterPlugin

class CryptoVaultPlugin : FlutterPlugin {
    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        AesHardwareKeyHostApi.setUp(binding.binaryMessenger, AesHardwareKeyHostApiImpl())
        RsaOaepHardwareKeyHostApi.setUp(binding.binaryMessenger, RsaOaepHardwareKeyHostApiImpl())
        RsaPssHardwareKeyHostApi.setUp(binding.binaryMessenger, RsaPssHardwareKeyHostApiImpl())
        Ed25519HardwareKeyHostApi.setUp(binding.binaryMessenger, Ed25519HardwareKeyHostApiImpl())
        X25519HardwareKeyHostApi.setUp(binding.binaryMessenger, X25519HardwareKeyHostApiImpl())
        EcdhHardwareKeyHostApi.setUp(binding.binaryMessenger, EcdhHardwareKeyHostApiImpl())
        HpkeHostApi.setUp(binding.binaryMessenger, HpkeHostApiImpl())
        EcdsaHardwareKeyHostApi.setUp(binding.binaryMessenger, EcdsaHardwareKeyHostApiImpl())
        KeyManagerHostApi.setUp(binding.binaryMessenger, KeyManagerHostApiImpl(binding.applicationContext))
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        AesHardwareKeyHostApi.setUp(binding.binaryMessenger, null)
        RsaOaepHardwareKeyHostApi.setUp(binding.binaryMessenger, null)
        RsaPssHardwareKeyHostApi.setUp(binding.binaryMessenger, null)
        Ed25519HardwareKeyHostApi.setUp(binding.binaryMessenger, null)
        X25519HardwareKeyHostApi.setUp(binding.binaryMessenger, null)
        EcdhHardwareKeyHostApi.setUp(binding.binaryMessenger, null)
        HpkeHostApi.setUp(binding.binaryMessenger, null)
        EcdsaHardwareKeyHostApi.setUp(binding.binaryMessenger, null)
        KeyManagerHostApi.setUp(binding.binaryMessenger, null)
    }
}
