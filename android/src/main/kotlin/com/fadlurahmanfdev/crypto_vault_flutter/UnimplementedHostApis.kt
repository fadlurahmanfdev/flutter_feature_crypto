package com.fadlurahmanfdev.crypto_vault_flutter

/**
 * Placeholders until each algorithm moves to the crypto_vault 4.0.0 contract. Only AES is ported so far.
 * Dart turns the `UNIMPLEMENTED` code into an `UnimplementedError`.
 */
private fun unimplemented(method: String): Nothing =
    throw CryptoVaultFlutterError("UNIMPLEMENTED", "$method is not implemented on Android yet", null)

internal class RsaKeyStoreHostApiImpl : RsaKeyStoreHostApi {
    override fun generateKey(alias: String, options: RsaKeyOptionsMessage): ByteArray = unimplemented("generateKey")
    override fun getPublicKey(alias: String): ByteArray = unimplemented("getPublicKey")
    override fun encrypt(alias: String, plainText: ByteArray, padding: RsaEncryptionPaddingMessage): ByteArray =
        unimplemented("encrypt")

    override fun decrypt(alias: String, encrypted: ByteArray, padding: RsaEncryptionPaddingMessage): ByteArray =
        unimplemented("decrypt")

    override fun sign(alias: String, data: ByteArray, padding: RsaSignaturePaddingMessage): ByteArray =
        unimplemented("sign")

    override fun verify(
        alias: String,
        data: ByteArray,
        signature: ByteArray,
        padding: RsaSignaturePaddingMessage,
    ): Boolean = unimplemented("verify")

    override fun isKeyExist(alias: String): Boolean = unimplemented("isKeyExist")
    override fun deleteKey(alias: String) = unimplemented("deleteKey")
}

internal class Ed25519KeyStoreHostApiImpl : Ed25519KeyStoreHostApi {
    override fun generateKey(alias: String, userAuthenticationValiditySeconds: Long?): ByteArray =
        unimplemented("generateKey")

    override fun getPublicKey(alias: String): ByteArray = unimplemented("getPublicKey")
    override fun sign(alias: String, data: ByteArray): ByteArray = unimplemented("sign")
    override fun verify(alias: String, data: ByteArray, signature: ByteArray): Boolean = unimplemented("verify")
    override fun isKeyExist(alias: String): Boolean = unimplemented("isKeyExist")
    override fun deleteKey(alias: String) = unimplemented("deleteKey")
}

internal class X25519KeyStoreHostApiImpl : X25519KeyStoreHostApi {
    override fun generateKey(alias: String, userAuthenticationValiditySeconds: Long?): ByteArray =
        unimplemented("generateKey")

    override fun getPublicKey(alias: String): ByteArray = unimplemented("getPublicKey")
    override fun deriveAesKey(alias: String, peerPublicKey: ByteArray, info: ByteArray, salt: ByteArray): ByteArray =
        unimplemented("deriveAesKey")

    override fun isKeyExist(alias: String): Boolean = unimplemented("isKeyExist")
    override fun deleteKey(alias: String) = unimplemented("deleteKey")
}

internal class HpkeXWingHostApiImpl : HpkeXWingHostApi {
    override fun isSupported(): Boolean = false
    override fun generateKey(): HpkeKeyPairMessage = unimplemented("generateKey")
    override fun encrypt(recipientPublicKey: ByteArray, plainText: ByteArray, info: ByteArray): ByteArray =
        unimplemented("encrypt")

    override fun decrypt(privateKey: ByteArray, publicKey: ByteArray, encrypted: ByteArray, info: ByteArray): ByteArray =
        unimplemented("decrypt")
}

internal class EcKeyStoreHostApiImpl : EcKeyStoreHostApi {
    override fun generateKey(alias: String, strongBoxBacked: Boolean, userAuthenticationValiditySeconds: Long?): ByteArray =
        unimplemented("generateKey")

    override fun getPublicKey(alias: String): ByteArray = unimplemented("getPublicKey")
    override fun sign(alias: String, data: ByteArray): ByteArray = unimplemented("sign")
    override fun verify(alias: String, data: ByteArray, signature: ByteArray): Boolean = unimplemented("verify")
    override fun deriveAesKey(alias: String, peerPublicKey: ByteArray, info: ByteArray, salt: ByteArray): ByteArray =
        unimplemented("deriveAesKey")

    override fun isKeyExist(alias: String): Boolean = unimplemented("isKeyExist")
    override fun deleteKey(alias: String) = unimplemented("deleteKey")
}
