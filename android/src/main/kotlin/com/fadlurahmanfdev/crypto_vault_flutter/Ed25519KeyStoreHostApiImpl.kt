package com.fadlurahmanfdev.crypto_vault_flutter

import android.annotation.SuppressLint
import com.fadlurahmanfdev.crypto_vault.api.ed25519.CryptoVaultED25519AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection

// Below Android 13 the library throws ALGORITHM_NOT_SUPPORTED itself.
@SuppressLint("NewApi")
internal class Ed25519KeyStoreHostApiImpl(
    private val vault: CryptoVaultED25519AndroidKeyStore = CryptoVaultED25519AndroidKeyStore.create(),
) : Ed25519KeyStoreHostApi {
    override fun generateKey(alias: String, userAuthenticationValiditySeconds: Long?): ByteArray = forwardErrors {
        vault.generateKey(
            alias,
            KeyProtection(userAuthenticationValiditySeconds = userAuthenticationValiditySeconds?.toInt()),
        )
    }

    override fun getPublicKey(alias: String): ByteArray = forwardErrors { vault.getPublicKey(alias) }

    override fun sign(alias: String, data: ByteArray): ByteArray = forwardErrors { vault.sign(alias, data) }

    override fun verify(alias: String, data: ByteArray, signature: ByteArray): Boolean =
        forwardErrors { vault.verify(alias, data, signature) }

    override fun isKeyExist(alias: String): Boolean = forwardErrors { vault.isKeyExist(alias) }

    override fun deleteKey(alias: String) = forwardErrors { vault.deleteKey(alias) }
}
