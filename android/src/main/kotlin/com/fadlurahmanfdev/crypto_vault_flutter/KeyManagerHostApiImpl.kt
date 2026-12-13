package com.fadlurahmanfdev.crypto_vault_flutter

import android.content.Context
import com.fadlurahmanfdev.crypto_vault.api.CryptoVaultKeyManager

internal class KeyManagerHostApiImpl(
    private val context: Context,
    private val keyManager: CryptoVaultKeyManager = CryptoVaultKeyManager.create(),
) : KeyManagerHostApi {
    override fun isStrongBoxSupported(): Boolean = forwardErrors { keyManager.isStrongBoxSupported(context) }
}
