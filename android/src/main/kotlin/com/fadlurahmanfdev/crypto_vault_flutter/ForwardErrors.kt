package com.fadlurahmanfdev.crypto_vault_flutter

import com.fadlurahmanfdev.crypto_vault.exception.CryptoVaultException

/** Sends the library's error code to Dart by name. */
internal inline fun <T> forwardErrors(block: () -> T): T = try {
    block()
} catch (e: CryptoVaultException) {
    throw CryptoVaultFlutterError(e.code.name, e.message)
}
