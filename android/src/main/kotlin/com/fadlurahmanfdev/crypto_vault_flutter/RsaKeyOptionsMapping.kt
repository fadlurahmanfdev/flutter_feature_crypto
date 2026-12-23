package com.fadlurahmanfdev.crypto_vault_flutter

import com.fadlurahmanfdev.crypto_vault.model.KeyProtection
import com.fadlurahmanfdev.crypto_vault.model.RSAKeyOptions

/** Only the Android settings are read. A setting left null keeps the library default. */
internal fun RsaKeyOptionsMessage.toLibrary(): RSAKeyOptions {
    val default = KeyProtection()
    return RSAKeyOptions(
        protection = KeyProtection(
            strongBoxBacked = android.strongBoxBacked ?: default.strongBoxBacked,
            userAuthenticationValiditySeconds =
                android.userAuthenticationValiditySeconds?.toInt() ?: default.userAuthenticationValiditySeconds,
            unlockedDeviceRequired = android.unlockedDeviceRequired ?: default.unlockedDeviceRequired,
        ),
    )
}
