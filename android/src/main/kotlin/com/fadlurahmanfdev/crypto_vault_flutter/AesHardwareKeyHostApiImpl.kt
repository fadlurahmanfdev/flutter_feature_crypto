package com.fadlurahmanfdev.crypto_vault_flutter

import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultAESAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.AESKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection

internal class AesHardwareKeyHostApiImpl(
    private val vault: CryptoVaultAESAndroidKeyStore = CryptoVaultAESAndroidKeyStore.create(),
) : AesHardwareKeyHostApi {
    override fun generateKey(identifier: String, iosService: String?, options: AesKeyOptionsMessage) = forwardErrors {
        // Only the Android settings are read. A setting left null keeps the library default.
        val default = KeyProtection()
        val android = options.android
        vault.generateKey(
            identifier,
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

    override fun encrypt(identifier: String, iosService: String?, plainText: ByteArray, aad: ByteArray): ByteArray =
        forwardErrors { vault.encrypt(identifier, plainText, aad) }

    override fun decrypt(identifier: String, iosService: String?, payload: ByteArray, aad: ByteArray): ByteArray =
        forwardErrors { vault.decrypt(identifier, payload, aad) }
}
