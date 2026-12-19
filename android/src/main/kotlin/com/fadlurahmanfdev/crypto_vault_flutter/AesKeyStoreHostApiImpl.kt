package com.fadlurahmanfdev.crypto_vault_flutter

import com.fadlurahmanfdev.crypto_vault.api.aes.CryptoVaultAESAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.AESKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection

internal class AesKeyStoreHostApiImpl(
    private val vault: CryptoVaultAESAndroidKeyStore = CryptoVaultAESAndroidKeyStore.create(),
) : AesKeyStoreHostApi {
    override fun generateKey(alias: String, options: AesKeyOptionsMessage) = forwardErrors {
        // Only the shared and the Android settings are read. The iOS settings are ignored here.
        vault.generateKey(
            alias,
            AESKeyOptions(
                protection = KeyProtection(
                    strongBoxBacked = options.android.strongBoxBacked,
                    userAuthenticationValiditySeconds = options.userAuthenticationValiditySeconds?.toInt(),
                    unlockedDeviceRequired = options.android.unlockedDeviceRequired,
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
