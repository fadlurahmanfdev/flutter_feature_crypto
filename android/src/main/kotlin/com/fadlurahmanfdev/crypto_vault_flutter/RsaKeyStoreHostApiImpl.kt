package com.fadlurahmanfdev.crypto_vault_flutter

import com.fadlurahmanfdev.crypto_vault.api.rsa.CryptoVaultRSAAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.RSAEncryptionPadding
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.RSASignaturePadding

internal class RsaKeyStoreHostApiImpl(
    private val vault: CryptoVaultRSAAndroidKeyStore = CryptoVaultRSAAndroidKeyStore.create(),
) : RsaKeyStoreHostApi {
    override fun generateKey(alias: String, options: RsaKeyOptionsMessage): ByteArray = forwardErrors {
        vault.generateKey(
            alias,
            RSAKeyOptions(
                keySize = options.keySize.toInt(),
                encryptionPadding = options.encryptionPadding.toVaultPadding(),
                signaturePadding = options.signaturePadding.toVaultPadding(),
                protection = KeyProtection(
                    strongBoxBacked = options.strongBoxBacked,
                    userAuthenticationValiditySeconds = options.userAuthenticationValiditySeconds?.toInt(),
                ),
            ),
        )
    }

    override fun getPublicKey(alias: String): ByteArray = forwardErrors { vault.getPublicKey(alias) }

    override fun encrypt(alias: String, plainText: ByteArray, padding: RsaEncryptionPaddingMessage): ByteArray =
        forwardErrors { vault.encrypt(alias, plainText, padding.toVaultPadding()) }

    override fun decrypt(alias: String, encrypted: ByteArray, padding: RsaEncryptionPaddingMessage): ByteArray =
        forwardErrors { vault.decrypt(alias, encrypted, padding.toVaultPadding()) }

    override fun sign(alias: String, data: ByteArray, padding: RsaSignaturePaddingMessage): ByteArray =
        forwardErrors { vault.sign(alias, data, padding.toVaultPadding()) }

    override fun verify(
        alias: String,
        data: ByteArray,
        signature: ByteArray,
        padding: RsaSignaturePaddingMessage,
    ): Boolean = forwardErrors { vault.verify(alias, data, signature, padding.toVaultPadding()) }

    override fun isKeyExist(alias: String): Boolean = forwardErrors { vault.isKeyExist(alias) }

    override fun deleteKey(alias: String) = forwardErrors { vault.deleteKey(alias) }

    private fun RsaEncryptionPaddingMessage.toVaultPadding(): RSAEncryptionPadding = when (this) {
        RsaEncryptionPaddingMessage.OAEP_SHA256 -> RSAEncryptionPadding.OAEP_SHA256
        RsaEncryptionPaddingMessage.PKCS1 -> RSAEncryptionPadding.PKCS1
    }

    private fun RsaSignaturePaddingMessage.toVaultPadding(): RSASignaturePadding = when (this) {
        RsaSignaturePaddingMessage.PSS -> RSASignaturePadding.PSS
        RsaSignaturePaddingMessage.PKCS1 -> RSASignaturePadding.PKCS1
    }
}
