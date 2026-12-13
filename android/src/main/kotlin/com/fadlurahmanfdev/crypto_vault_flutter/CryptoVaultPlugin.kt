package com.fadlurahmanfdev.crypto_vault_flutter

import io.flutter.embedding.engine.plugins.FlutterPlugin

class CryptoVaultPlugin : FlutterPlugin {
    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        AesKeyStoreHostApi.setUp(binding.binaryMessenger, AesKeyStoreHostApiImpl())
        RsaKeyStoreHostApi.setUp(binding.binaryMessenger, RsaKeyStoreHostApiImpl())
        KeyManagerHostApi.setUp(binding.binaryMessenger, KeyManagerHostApiImpl(binding.applicationContext))
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        AesKeyStoreHostApi.setUp(binding.binaryMessenger, null)
        RsaKeyStoreHostApi.setUp(binding.binaryMessenger, null)
        KeyManagerHostApi.setUp(binding.binaryMessenger, null)
    }
}
