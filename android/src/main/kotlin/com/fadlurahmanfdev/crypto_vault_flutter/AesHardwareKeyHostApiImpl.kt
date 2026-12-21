package com.fadlurahmanfdev.crypto_vault_flutter

import com.fadlurahmanfdev.crypto_vault.api.aes.CryptoVaultAESAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.AESKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection

internal class AesHardwareKeyHostApiImpl(
    private val vault: CryptoVaultAESAndroidKeyStore = CryptoVaultAESAndroidKeyStore.create(),
) : AesHardwareKeyHostApi {
    override fun generateKey(alias: String, options: AesKeyOptionsMessage) = forwardErrors {
        // Only the Android settings are read. A setting left null keeps the library default.
        val default = KeyProtection()
        val android = options.android
        vault.generateKey(
            alias,
            AESKeyOptions(
                protection = KeyProtection(
                    strongBoxBacked = android.strongBoxBacked ?: default.strongBoxBacked,
                    userAuthenticationValiditySeconds =
                        android.userAuthenticationValiditySeconds?.toInt()
                            ?: default.userAuthenticationValiditySeconds,
                    unlockedDeviceRequired = android.unlockedDeviceRequired ?: default.unlockedDeviceRequired,
                ),
            ),
        )
    }

    override fun encrypt(alias: String, plainText: ByteArray, aad: ByteArray): ByteArray =
        forwardErrors { vault.encrypt(alias, plainText, aad) }

    override fun decrypt(alias: String, payload: ByteArray, aad: ByteArray): ByteArray =
        forwardErrors { vault.decrypt(alias, payload, aad) }

    override fun isKeyExist(alias: String): Boolean = forwardErrors { vault.isKeyExist(alias) }

    override fun deleteKey(alias: String) = forwardErrors { vault.deleteKey(alias) }
}
