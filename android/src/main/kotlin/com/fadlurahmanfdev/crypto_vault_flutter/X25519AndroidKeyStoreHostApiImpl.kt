package com.fadlurahmanfdev.crypto_vault_flutter

import android.annotation.SuppressLint
import com.fadlurahmanfdev.crypto_vault.api.keyagreement.CryptoVaultX25519AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.X25519KeyOptions

// The library needs Android 13 and throws ALGORITHM_NOT_SUPPORTED below it, so this class adds no check.
@SuppressLint("NewApi")
internal class X25519AndroidKeyStoreHostApiImpl(
    private val vault: CryptoVaultX25519AndroidKeyStore = CryptoVaultX25519AndroidKeyStore.create(),
) : X25519AndroidKeyStoreHostApi {
    override fun generateKey(alias: String, options: AndroidX25519KeyOptionsMessage): ByteArray = forwardErrors {
        // A setting left null keeps the library default. StrongBox is never asked for.
        val default = KeyProtection()
        vault.generateKey(
            alias,
            X25519KeyOptions(
                protection = KeyProtection(
                    userAuthenticationValiditySeconds =
                        options.userAuthenticationValiditySeconds?.toInt()
                            ?: default.userAuthenticationValiditySeconds,
                    unlockedDeviceRequired = options.unlockedDeviceRequired ?: default.unlockedDeviceRequired,
                ),
            ),
        )
    }

    override fun getPublicKey(alias: String): ByteArray = forwardErrors { vault.getPublicKey(alias) }

    override fun deriveAesKey(alias: String, peerPublicKey: ByteArray, info: ByteArray, salt: ByteArray): ByteArray =
        forwardErrors { vault.deriveAESKey(alias, peerPublicKey, info, salt) }

    override fun isKeyExist(alias: String): Boolean = forwardErrors { vault.isKeyExist(alias) }

    override fun deleteKey(alias: String) = forwardErrors { vault.deleteKey(alias) }
}
