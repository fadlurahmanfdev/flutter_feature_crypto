package com.fadlurahmanfdev.crypto_vault_flutter

import com.fadlurahmanfdev.crypto_vault.api.encryption.CryptoVaultRSAOAEPAndroidKeyStore

internal class RsaOaepHardwareKeyHostApiImpl(
    private val vault: CryptoVaultRSAOAEPAndroidKeyStore = CryptoVaultRSAOAEPAndroidKeyStore.create(),
) : RsaOaepHardwareKeyHostApi {
    override fun generateKey(identifier: String, iosService: String?, options: RsaKeyOptionsMessage): ByteArray = forwardErrors {
        vault.generateKey(identifier, options.toLibrary())
    }

    override fun getPublicKey(identifier: String, iosService: String?): ByteArray = forwardErrors { vault.getPublicKey(identifier) }

    override fun decrypt(identifier: String, iosService: String?, encrypted: ByteArray): ByteArray =
        forwardErrors { vault.decrypt(identifier, encrypted) }
}
