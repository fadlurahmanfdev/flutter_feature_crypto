package com.fadlurahmanfdev.crypto_vault_flutter

import android.annotation.SuppressLint
import com.fadlurahmanfdev.crypto_vault.api.x25519.CryptoVaultX25519AndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection

// Below Android 13 the library throws ALGORITHM_NOT_SUPPORTED itself.
@SuppressLint("NewApi")
internal class X25519KeyStoreHostApiImpl(
    private val vault: CryptoVaultX25519AndroidKeyStore = CryptoVaultX25519AndroidKeyStore.create(),
) : X25519KeyStoreHostApi {
    override fun generateKey(alias: String, userAuthenticationValiditySeconds: Long?): ByteArray = forwardErrors {
        vault.generateKey(
            alias,
            KeyProtection(userAuthenticationValiditySeconds = userAuthenticationValiditySeconds?.toInt()),
        )
    }

    override fun getPublicKey(alias: String): ByteArray = forwardErrors { vault.getPublicKey(alias) }

    override fun deriveAesKey(alias: String, peerPublicKey: ByteArray, info: ByteArray, salt: ByteArray): ByteArray =
        forwardErrors { vault.deriveAESKey(alias, peerPublicKey, saltBytes = salt, infoBytes = info) }

    override fun isKeyExist(alias: String): Boolean = forwardErrors { vault.isKeyExist(alias) }

    override fun deleteKey(alias: String) = forwardErrors { vault.deleteKey(alias) }
}
