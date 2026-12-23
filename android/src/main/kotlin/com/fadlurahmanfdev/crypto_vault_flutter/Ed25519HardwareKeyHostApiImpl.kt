package com.fadlurahmanfdev.crypto_vault_flutter

import android.annotation.SuppressLint
import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultED25519AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.Ed25519KeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection

// The library needs Android 13 and throws ALGORITHM_NOT_SUPPORTED below it, so this class adds no check.
@SuppressLint("NewApi")
internal class Ed25519HardwareKeyHostApiImpl(
    private val vault: CryptoVaultED25519AndroidKeyStore = CryptoVaultED25519AndroidKeyStore.create(),
) : Ed25519HardwareKeyHostApi {
    override fun generateKey(identifier: String, iosService: String?, options: Ed25519KeyOptionsMessage): ByteArray = forwardErrors {
        // A setting left null keeps the library default. StrongBox is never asked for.
        val default = KeyProtection()
        val android = options.android
        vault.generateKey(
            identifier,
            Ed25519KeyOptions(
                protection = KeyProtection(
                    userAuthenticationValiditySeconds =
                        android.userAuthenticationValiditySeconds?.toInt()
                            ?: default.userAuthenticationValiditySeconds,
                    unlockedDeviceRequired = android.unlockedDeviceRequired ?: default.unlockedDeviceRequired,
                ),
            ),
        )
    }

    override fun sign(identifier: String, iosService: String?, data: ByteArray): ByteArray =
        forwardErrors { vault.sign(identifier, data) }
}
