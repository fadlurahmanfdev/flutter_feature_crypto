package com.fadlurahmanfdev.crypto_vault_flutter

import com.fadlurahmanfdev.crypto_vault.api.signing.CryptoVaultECDSAAndroidKeyStore
import com.fadlurahmanfdev.crypto_vault.model.ECKeyOptions
import com.fadlurahmanfdev.crypto_vault.model.KeyProtection

internal class EcdsaHardwareKeyHostApiImpl(
    private val vault: CryptoVaultECDSAAndroidKeyStore = CryptoVaultECDSAAndroidKeyStore.create(),
) : EcdsaHardwareKeyHostApi {
    override fun generateKey(identifier: String, options: EcdsaKeyOptionsMessage): ByteArray = forwardErrors {
        // A setting left null keeps the library default.
        val default = KeyProtection()
        val android = options.android
        vault.generateKey(
            identifier,
            ECKeyOptions(
                protection = KeyProtection(
                    strongBoxBacked = android.strongBoxBacked,
                    userAuthenticationValiditySeconds =
                        android.userAuthenticationValiditySeconds?.toInt()
                            ?: default.userAuthenticationValiditySeconds,
                    unlockedDeviceRequired = android.unlockedDeviceRequired ?: default.unlockedDeviceRequired,
                ),
            ),
        )
    }

    override fun getPublicKey(identifier: String): ByteArray = forwardErrors { vault.getPublicKey(identifier) }

    override fun sign(identifier: String, data: ByteArray): ByteArray =
        forwardErrors { vault.sign(identifier, data) }

    override fun isKeyExist(identifier: String): Boolean = forwardErrors { vault.isKeyExist(identifier) }

    override fun deleteKey(identifier: String) = forwardErrors { vault.deleteKey(identifier) }
}
