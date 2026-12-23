package com.fadlurahmanfdev.crypto_vault_flutter

import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultRSAPSSAndroidKeyStore

internal class RsaPssHardwareKeyHostApiImpl(
    private val vault: CryptoVaultRSAPSSAndroidKeyStore = CryptoVaultRSAPSSAndroidKeyStore.create(),
) : RsaPssHardwareKeyHostApi {
    override fun generateKey(identifier: String, iosService: String?, options: RsaKeyOptionsMessage): ByteArray = forwardErrors {
        vault.generateKey(identifier, options.toLibrary())
    }

    override fun getPublicKey(identifier: String, iosService: String?): ByteArray = forwardErrors { vault.getPublicKey(identifier) }

    override fun sign(identifier: String, iosService: String?, data: ByteArray): ByteArray =
        forwardErrors { vault.sign(identifier, data) }
}
