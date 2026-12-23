import CryptoVault
import Foundation

// The alias check and the error mapping that every adapter shares. One place
// keeps the mapping table of section 5 in `doc/grand_design.md` the same for
// every scheme.

func pigeonFail(_ code: String, _ message: String) -> CryptoVaultPigeonError {
  CryptoVaultPigeonError(code: code, message: message, details: nil)
}

func checkAlias(_ alias: String) throws {
  if alias.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
    throw pigeonFail("INVALID_KEY_ALIAS", "The key alias is blank")
  }
}

/// Opens a stored key with the enclave key `tag`. Saved bytes that can no longer
/// be opened mean the key is lost.
func openStoredKey(_ encrypted: Data, tag: String) throws -> Data {
  do {
    return try CryptoVaultECIES().decrypt(encrypted, tag: tag)
  } catch CryptoVaultError.keyUnavailable, CryptoVaultError.decryptionFailed {
    throw pigeonFail("KEY_PERMANENTLY_INVALIDATED", "The stored key can no longer be opened")
  }
}

/// The Keychain of the service the app chose, or of the library default.
func keychainManager(_ service: String?) -> CryptoVaultKeychainManager {
  service.map { CryptoVaultKeychainManager(service: $0) } ?? CryptoVaultKeychainManager()
}

/// Removes everything kept under `identifier`: the saved bytes in the Keychain,
/// then the enclave key. Either one may be missing.
func deleteStoredKey(_ identifier: String, service: String?, subject: String) throws {
  try checkAlias(identifier)
  do {
    try keychainManager(service).delete(account: identifier)
    try CryptoVaultSEKeyManager().deleteSecureEnclaveKey(tag: identifier)
  } catch {
    throw pigeonError(error, subject: subject)
  }
}

/// Sends the library's error to Dart under the plugin code of the table in
/// section 5 of `doc/grand_design.md`. `subject` names the scheme in the message
/// ("AES", "Ed25519"). Failures on untrusted input carry no detail, as in the
/// library. An adapter that tells "no key" from "key lost" handles
/// `keyUnavailable` before it calls this.
func pigeonError(_ error: Error, subject: String) -> CryptoVaultPigeonError {
  if let known = error as? CryptoVaultPigeonError { return known }
  guard let error = error as? CryptoVaultError else {
    return pigeonFail("UNKNOWN", "Unexpected failure: \(error)")
  }
  switch error {
  case .invalidKey:
    return pigeonFail("INVALID_KEY", "The \(subject) key is not valid")
  case .keyAgreementFailed:
    // The library says nothing more. On a stored key the cause is a bad peer
    // key or a failed agreement, and the Android library reports a bad peer key
    // as INVALID_KEY.
    return pigeonFail("INVALID_KEY", "The peer public key is not valid for \(subject)")
  case .decryptionFailed:
    return pigeonFail("INTEGRITY_CHECK_FAILED", "Failed to decrypt with \(subject)")
  case .invalidConfiguration:
    return pigeonFail("INVALID_ARGUMENT", "The alias is empty or longer than 128 bytes")
  case .keyAlreadyExists:
    return pigeonFail(
      "KEY_ALREADY_EXISTS", "A key already exists for this alias. Delete it first to replace it.")
  case .keyUnavailable:
    return pigeonFail("KEY_NOT_FOUND", "No key is available for this alias")
  case .userAuthenticationFailed:
    return pigeonFail("USER_NOT_AUTHENTICATED", "The user did not authenticate")
  case .keyLocked:
    return pigeonFail("USER_NOT_AUTHENTICATED", "The device is locked. Unlock it and try again")
  case .hardwareUnavailable:
    return pigeonFail(
      "ALGORITHM_NOT_SUPPORTED",
      "The Secure Enclave is not available on this device or in the Simulator")
  default:
    return pigeonFail("UNKNOWN", "The \(subject) operation failed: \(error)")
  }
}
