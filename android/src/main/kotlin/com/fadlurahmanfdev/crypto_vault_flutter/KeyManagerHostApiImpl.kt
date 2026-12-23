package com.fadlurahmanfdev.crypto_vault_flutter

import android.content.Context
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyStoreManager
import com.fadlurahmanfdev.crypto_vault.model.KeyProtectionLevel

internal class KeyManagerHostApiImpl(
    private val context: Context,
    private val keyManager: CryptoVaultKeyStoreManager = CryptoVaultKeyStoreManager.create(),
) : KeyManagerHostApi {
    /** StrongBox is asked first, because the TEE check makes and deletes a probe key. */
    override fun isHardwareKeySupported(): Boolean =
        forwardErrors { keyManager.isStrongBoxSupported(context) || keyManager.isTeeSupported() }

    override fun getKeyProtectionLevel(identifier: String): KeyProtectionLevelMessage = forwardErrors {
        when (keyManager.getKeyProtectionLevel(identifier)) {
            KeyProtectionLevel.SOFTWARE -> KeyProtectionLevelMessage.SOFTWARE
            KeyProtectionLevel.SECURE_HARDWARE -> KeyProtectionLevelMessage.SECURE_HARDWARE
            KeyProtectionLevel.TRUSTED_ENVIRONMENT -> KeyProtectionLevelMessage.TRUSTED_ENVIRONMENT
            KeyProtectionLevel.STRONG_BOX -> KeyProtectionLevelMessage.STRONG_BOX
            KeyProtectionLevel.UNKNOWN -> KeyProtectionLevelMessage.UNKNOWN
        }
    }
}
