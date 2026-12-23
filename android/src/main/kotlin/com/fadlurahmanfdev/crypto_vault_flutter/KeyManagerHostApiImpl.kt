package com.fadlurahmanfdev.crypto_vault_flutter

import android.content.Context
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyStoreManager

internal class KeyManagerHostApiImpl(
    private val context: Context,
    private val keyManager: CryptoVaultKeyStoreManager = CryptoVaultKeyStoreManager.create(),
) : KeyManagerHostApi {
    override fun isStrongBoxSupported(): Boolean = forwardErrors { keyManager.isStrongBoxSupported(context) }
}
