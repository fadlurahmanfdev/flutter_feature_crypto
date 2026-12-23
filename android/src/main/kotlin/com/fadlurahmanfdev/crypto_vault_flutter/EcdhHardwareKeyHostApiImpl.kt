package com.fadlurahmanfdev.crypto_vault_flutter

import android.annotation.SuppressLint
import com.fadlurahmanfdev.crypto_vault.api.keyagreement.CryptoVaultECDHAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.ECKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection

// The library needs Android 12 and throws ALGORITHM_NOT_SUPPORTED below it, so this class adds no check.
@SuppressLint("NewApi")
internal class EcdhHardwareKeyHostApiImpl(
    private val vault: CryptoVaultECDHAndroidKeyStore = CryptoVaultECDHAndroidKeyStore.create(),
) : EcdhHardwareKeyHostApi {
    override fun generateKey(alias: String, options: EcdhKeyOptionsMessage): ByteArray = forwardErrors {
        // A setting left null keeps the library default.
        val default = KeyProtection()
        val android = options.android
        vault.generateKey(
            alias,
            ECKeyOptions(
                protection = KeyProtection(
                    strongBoxBacked = android.strongBoxBacked,
                    userAuthenticationValiditySeconds =
                        android.userAuthenticationValiditySeconds?.toInt()
                            ?: default.userAuthenticationValiditySeconds,
                    unlockedDeviceRequired = android.unlockedDeviceRequired ?: default.unlockedDeviceRequired,
                ),
            ),
        )
    }

    override fun getPublicKey(alias: String): ByteArray = forwardErrors { vault.getPublicKey(alias) }

    override fun deriveAesKey(
        alias: String,
        peerPublicKey: ByteArray,
        peerPoint: ByteArray,
        info: ByteArray,
        salt: ByteArray,
    ): ByteArray =
        forwardErrors { vault.deriveAESKey(alias, peerPublicKey, info, salt) }

    override fun isKeyExist(alias: String): Boolean = forwardErrors { vault.isKeyExist(alias) }

    override fun deleteKey(alias: String) = forwardErrors { vault.deleteKey(alias) }
}
