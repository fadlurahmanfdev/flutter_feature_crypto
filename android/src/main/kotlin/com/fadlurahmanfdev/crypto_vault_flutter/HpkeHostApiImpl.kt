package com.fadlurahmanfdev.crypto_vault_flutter

import com.fadlurahmanfdev.crypto_vault.api.hybrid.CryptoVaultHPKE
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import com.fadlurahmanfdev.crypto_vault.model.HPKESuite

internal class HpkeHostApiImpl(
    private val vault: CryptoVaultHPKE = CryptoVaultHPKE.create(),
) : HpkeHostApi {
    override fun isSupported(suite: HpkeSuiteMessage): Boolean = forwardErrors { vault.isSupported(suite.toSuite()) }

    override fun generateKey(suite: HpkeSuiteMessage): HpkeKeyMessage = forwardErrors {
        val pair = vault.generateKey(suite.toSuite())
        // Kotlin hands the private key to the caller, so Dart keeps it inside its key pair object.
        HpkeKeyMessage(
            suite = suite,
            publicKey = pair.publicKeyBytes,
            privateKey = pair.privateKeyBytes,
            handle = null,
        )
    }

    override fun encrypt(
        recipientPublicKey: ByteArray,
        plainText: ByteArray,
        info: ByteArray,
        suite: HpkeSuiteMessage,
    ): ByteArray = forwardErrors { vault.encrypt(recipientPublicKey, plainText, info, suite.toSuite()) }

    override fun decrypt(key: HpkeKeyMessage, encrypted: ByteArray, info: ByteArray): ByteArray = forwardErrors {
        // Only the Android field is read. A missing private key reaches the library as an empty key,
        // which it rejects with INVALID_KEY.
        val pair = CryptoVaultKeyPair(
            privateKeyBytes = key.privateKey ?: ByteArray(0),
            publicKeyBytes = key.publicKey,
        )
        vault.decrypt(pair, encrypted, info, key.suite.toSuite())
    }

    // Kotlin keeps no state between calls, so there is nothing to release.
    override fun releaseKey(key: HpkeKeyMessage) = Unit

    private fun HpkeSuiteMessage.toSuite(): HPKESuite = when (this) {
        HpkeSuiteMessage.X25519 -> HPKESuite.X25519
        HpkeSuiteMessage.X_WING -> HPKESuite.X_WING
    }
}
