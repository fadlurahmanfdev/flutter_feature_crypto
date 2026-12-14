package com.fadlurahmanfdev.crypto_vault_flutter

import android.annotation.SuppressLint
import com.fadlurahmanfdev.crypto_vault.api.ec.CryptoVaultECAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection

// Below Android 12 the library throws ALGORITHM_NOT_SUPPORTED for key agreement itself.
@SuppressLint("NewApi")
internal class EcKeyStoreHostApiImpl(
    private val vault: CryptoVaultECAndroidKeyStore = CryptoVaultECAndroidKeyStore.create(),
) : EcKeyStoreHostApi {
    override fun generateKey(
        alias: String,
        strongBoxBacked: Boolean,
        userAuthenticationValiditySeconds: Long?,
    ): ByteArray = forwardErrors {
        vault.generateKey(
            alias,
            KeyProtection(
                strongBoxBacked = strongBoxBacked,
                userAuthenticationValiditySeconds = userAuthenticationValiditySeconds?.toInt(),
            ),
        )
    }

    override fun getPublicKey(alias: String): ByteArray = forwardErrors { vault.getPublicKey(alias) }

    override fun sign(alias: String, data: ByteArray): ByteArray = forwardErrors { vault.sign(alias, data) }

    override fun verify(alias: String, data: ByteArray, signature: ByteArray): Boolean =
        forwardErrors { vault.verify(alias, data, signature) }

    override fun deriveAesKey(alias: String, peerPublicKey: ByteArray, info: ByteArray, salt: ByteArray): ByteArray =
        forwardErrors { vault.deriveAESKey(alias, peerPublicKey, saltBytes = salt, infoBytes = info) }

    override fun isKeyExist(alias: String): Boolean = forwardErrors { vault.isKeyExist(alias) }

    override fun deleteKey(alias: String) = forwardErrors { vault.deleteKey(alias) }
}
