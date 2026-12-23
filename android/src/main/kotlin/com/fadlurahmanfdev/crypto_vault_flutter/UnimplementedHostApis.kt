package com.fadlurahmanfdev.crypto_vault_flutter

/**
 * Placeholders until each algorithm moves to the crypto_vault 4.0.0 contract. Only AES is ported so far.
 * Dart turns the `UNIMPLEMENTED` code into an `UnimplementedError`.
 */
private fun unimplemented(method: String): Nothing =
    throw CryptoVaultFlutterError("UNIMPLEMENTED", "$method is not implemented on Android yet", null)

internal class EcKeyStoreHostApiImpl : EcKeyStoreHostApi {
    override fun generateKey(alias: String, strongBoxBacked: Boolean, userAuthenticationValiditySeconds: Long?): ByteArray =
        unimplemented("generateKey")

    override fun getPublicKey(alias: String): ByteArray = unimplemented("getPublicKey")
    override fun sign(alias: String, data: ByteArray): ByteArray = unimplemented("sign")
    override fun verify(alias: String, data: ByteArray, signature: ByteArray): Boolean = unimplemented("verify")
    override fun isKeyExist(alias: String): Boolean = unimplemented("isKeyExist")
    override fun deleteKey(alias: String) = unimplemented("deleteKey")
}
