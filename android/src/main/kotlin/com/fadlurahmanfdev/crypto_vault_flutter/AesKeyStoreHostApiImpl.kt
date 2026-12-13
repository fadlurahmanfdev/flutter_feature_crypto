package com.fadlurahmanfdev.crypto_vault_flutter

import com.fadlurahmanfdev.crypto_vault.api.aes.CryptoVaultAESAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.AESKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.AESMode
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection

internal class AesKeyStoreHostApiImpl(
    private val vault: CryptoVaultAESAndroidKeyStore = CryptoVaultAESAndroidKeyStore.create(),
) : AesKeyStoreHostApi {
    override fun generateKey(alias: String, options: AesKeyOptionsMessage) = forwardErrors {
        vault.generateKey(
            alias,
            AESKeyOptions(
                keySize = options.keySize.toInt(),
                mode = options.mode.toVaultMode(),
                protection = KeyProtection(
                    strongBoxBacked = options.strongBoxBacked,
                    userAuthenticationValiditySeconds = options.userAuthenticationValiditySeconds?.toInt(),
                ),
            ),
        )
    }

    override fun encrypt(alias: String, plainText: ByteArray, mode: AesModeMessage): EncryptedDataMessage =
        forwardErrors {
            val result = vault.encrypt(alias, plainText, mode.toVaultMode())
            EncryptedDataMessage(encryptedBytes = result.encryptedBytes, ivBytes = result.ivBytes)
        }

    override fun decrypt(alias: String, encrypted: ByteArray, iv: ByteArray, mode: AesModeMessage): ByteArray =
        forwardErrors { vault.decrypt(alias, encrypted, iv, mode.toVaultMode()) }

    override fun isKeyExist(alias: String): Boolean = forwardErrors { vault.isKeyExist(alias) }

    override fun deleteKey(alias: String) = forwardErrors { vault.deleteKey(alias) }

    private fun AesModeMessage.toVaultMode(): AESMode = when (this) {
        AesModeMessage.GCM -> AESMode.GCM
        AesModeMessage.CBC -> AESMode.CBC
    }
}
