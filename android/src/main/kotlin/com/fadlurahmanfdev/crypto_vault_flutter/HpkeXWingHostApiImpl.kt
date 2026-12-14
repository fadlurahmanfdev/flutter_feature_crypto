package com.fadlurahmanfdev.crypto_vault_flutter

import com.fadlurahmanfdev.crypto_vault.api.hpke.CryptoVaultHPKE
import com.fadlurahmanfdev.crypto_vault.model.CryptoVaultKeyPair
import com.fadlurahmanfdev.crypto_vault.model.HPKESuite

internal class HpkeXWingHostApiImpl(
    private val vault: CryptoVaultHPKE = CryptoVaultHPKE.create(),
) : HpkeXWingHostApi {
    override fun isSupported(): Boolean = forwardErrors { vault.isSupported(HPKESuite.X_WING) }

    override fun generateKey(): HpkeKeyPairMessage = forwardErrors {
        val keyPair = vault.generateKey(HPKESuite.X_WING)
        HpkeKeyPairMessage(publicKey = keyPair.publicKeyBytes, privateKey = keyPair.privateKeyBytes)
    }

    override fun encrypt(recipientPublicKey: ByteArray, plainText: ByteArray, info: ByteArray): ByteArray =
        forwardErrors { vault.encrypt(recipientPublicKey, plainText, info, HPKESuite.X_WING) }

    override fun decrypt(
        privateKey: ByteArray,
        publicKey: ByteArray,
        encrypted: ByteArray,
        info: ByteArray,
    ): ByteArray = forwardErrors {
        vault.decrypt(CryptoVaultKeyPair(privateKey, publicKey), encrypted, info, HPKESuite.X_WING)
    }
}
