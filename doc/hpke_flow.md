# HPKE flow

A short guide to [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html), Hybrid Public Key Encryption, as `CryptoVaultHpke` uses it with the `x25519` suite.

**Idea:** anyone with the recipient's public key can encrypt. Only the holder of the private key can decrypt.

## Suite

| Part | Algorithm | RFC id |
|---|---|---|
| KEM (agree on a secret) | DHKEM(X25519, HKDF-SHA256) | `0x0020` |
| KDF (derive keys) | HKDF-SHA256 | `0x0001` |
| AEAD (encrypt) | AES-256-GCM | `0x0002` |

Mode: **base** (`0x00`), which does not prove who sent the message.

## Words

| Word | Meaning | Secret? |
|---|---|---|
| `R_priv`, `R_pub` | Recipient's long-term key pair | `R_priv` only |
| `E_priv`, `E_pub` | Sender's one-time (ephemeral) key pair | `E_priv` only |
| `enc` | "Encapsulated key". For X25519 it is `E_pub` | No |
| `dh` | Raw X25519 result, 32 bytes | Yes |
| `shared_secret` | HKDF of `dh`, bound to `E_pub` and `R_pub` | Yes |
| `key`, `nonce` | What AES-GCM uses | Yes |
| `info` | Your label for the purpose. Both sides need the same bytes | No |
| `cipherText` | The scrambled message, same length as the plain text | No |
| `tag` | 16-byte tamper check | No |

## Flow

```mermaid
sequenceDiagram
    participant S as Sender (mobile)
    participant R as Recipient (backend)
    R->>S: R_pub (once)
    Note over S: make E_priv, E_pub<br/>dh = X25519(E_priv, R_pub)<br/>derive key, nonce<br/>encrypt
    S->>R: E_pub + cipherText + tag
    Note over R: dh = X25519(R_priv, E_pub)<br/>derive the same key, nonce<br/>decrypt
```

## Step by step

### Setup (once)

| # | Who | Input | Output |
|---|---|---|---|
| 0 | Recipient | random bytes | `R_priv` (kept), `R_pub` (shared) |

### Sender

| # | Step | Input | Output |
|---|---|---|---|
| 1 | Make a one-time key pair | random bytes | `E_priv`, `E_pub` |
| 2 | Diffie-Hellman | `E_priv`, `R_pub` | `dh` |
| 3 | KEM derivation (§4.1) | `dh`, `E_pub`, `R_pub` | `shared_secret` |
| 4 | Key schedule (§5.1) | `shared_secret`, `info` | `key` (32), `nonce` (12) |
| 5 | Encrypt (§5.2) | `key`, `nonce`, plain text | `cipherText`, `tag` |
| 6 | Join, then discard `E_priv` | `E_pub`, `cipherText`, `tag` | `payload` |

### Recipient

| # | Step | Input | Output |
|---|---|---|---|
| 7 | Split | `payload` | `E_pub`, `cipherText`, `tag` |
| 8 | Diffie-Hellman | `R_priv`, `E_pub` | the same `dh` |
| 9 | KEM derivation | `dh`, `E_pub`, `R_pub` | the same `shared_secret` |
| 10 | Key schedule | `shared_secret`, `info` | the same `key`, `nonce` |
| 11 | Decrypt | `key`, `nonce`, `cipherText`, `tag` | plain text, or an error |

## The derivations

HPKE wraps HKDF so that every value is tied to the protocol and the suite (§4):

```
LabeledExtract(salt, label, ikm)    = Extract(salt, "HPKE-v1" ‖ suite_id ‖ label ‖ ikm)
LabeledExpand(prk, label, info, L)  = Expand(prk, L (2 bytes) ‖ "HPKE-v1" ‖ suite_id ‖ label ‖ info, L)
```

Step 3, with `suite_id = "KEM" ‖ 0x0020`:

```
eae_prk       = LabeledExtract("", "eae_prk", dh)
shared_secret = LabeledExpand(eae_prk, "shared_secret", E_pub ‖ R_pub, 32)
```

Step 4, with `suite_id = "HPKE" ‖ 0x0020 ‖ 0x0001 ‖ 0x0002`:

```
context = 0x00 ‖ LabeledExtract("", "psk_id_hash", "")
               ‖ LabeledExtract("", "info_hash", info)
secret  = LabeledExtract(shared_secret, "secret", "")
key     = LabeledExpand(secret, "key", context, 32)
nonce   = LabeledExpand(secret, "base_nonce", context, 12)
```

The RFC XORs `base_nonce` with a message counter. Each `encrypt` call sends one message, number 0, so the nonce is `base_nonce` itself.

## Payload

The RFC does not define a wire format (§10). This library joins the parts:

```
| E_pub (32 bytes) | cipherText (n bytes) | tag (16 bytes) |
```

A 9-byte message gives a 57-byte payload. The AAD is empty.

## Code

```dart
final hpke = CryptoVaultHpke();
final info = utf8.encode('com.example.app/v1/message');

// Recipient, once
final recipient = await hpke.generateKey();

// Sender: steps 1-6
final payload = await hpke.encrypt(
  recipientPublicKey: recipient.publicKeyBytes,
  plainText: utf8.encode('Passw0rd!'),
  info: info,
);

// Recipient: steps 7-11
final plainText = await hpke.decrypt(
  recipientKeyPair: recipient,
  encrypted: payload,
  info: info,
);
```

A backend can use any RFC 9180 library set to the same suite, base mode and empty AAD. It takes `enc` (the first 32 bytes) and the cipher text with its tag (the rest).

## What HPKE does not do (§9)

| Gap | What to do |
|---|---|
| No sender proof in base mode | Authenticate the request, or sign it |
| No replay protection for a resent payload | Put a request id and time inside the plain text, and reject repeats |
| A leaked `R_priv` opens past payloads | Guard it (KMS or HSM) and rotate it |
| Message length is visible | Pad the plain text if the length is sensitive |
| No check that `R_pub` is genuine | Ship it in the app, or verify its signature |

Keep using HTTPS. HPKE adds protection for sensitive data and does not replace it.
