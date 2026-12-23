package com.fadlurahmanfdev.crypto_vault_flutter

import android.annotation.SuppressLint
import com.fadlurahmanfdev.crypto_vault.api.keyagreement.CryptoVaultX25519AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.X25519KeyOptions

// The library needs Android 13 and throws ALGORITHM_NOT_SUPPORTED below it, so this class adds no check.
@SuppressLint("NewApi")
internal class X25519HardwareKeyHostApiImpl(
    private val vault: CryptoVaultX25519AndroidKeyStore = CryptoVaultX25519AndroidKeyStore.create(),
) : X25519HardwareKeyHostApi {
    override fun generateKey(identifier: String, options: X25519KeyOptionsMessage): ByteArray = forwardErrors {
        // A setting left null keeps the library default. StrongBox is never asked for.
        val default = KeyProtection()
        val android = options.android
        vault.generateKey(
            identifier,
            X25519KeyOptions(
                protection = KeyProtection(
                    userAuthenticationValiditySeconds =
                        android.userAuthenticationValiditySeconds?.toInt()
                            ?: default.userAuthenticationValiditySeconds,
                    unlockedDeviceRequired = android.unlockedDeviceRequired ?: default.unlockedDeviceRequired,
                ),
            ),
        )
    }

    override fun getPublicKey(identifier: String): ByteArray = forwardErrors { vault.getPublicKey(identifier) }

    override fun deriveAesKey(identifier: String, peerPublicKey: ByteArray, info: ByteArray, salt: ByteArray): ByteArray =
        forwardErrors { vault.deriveAESKey(identifier, peerPublicKey, info, salt) }

    override fun isKeyExist(identifier: String): Boolean = forwardErrors { vault.isKeyExist(identifier) }

    override fun deleteKey(identifier: String) = forwardErrors { vault.deleteKey(identifier) }
}
