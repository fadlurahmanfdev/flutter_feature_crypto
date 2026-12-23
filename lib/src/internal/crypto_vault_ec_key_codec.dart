import 'dart:typed_data';

import 'package:pointycastle/asn1.dart';
import 'package:pointycastle/export.dart';

/// DER encoding of P-256 keys (X.509 for public keys, PKCS#8 for private keys)
/// and of ECDSA signatures (`r | s`).
///
/// The decoders throw when the bytes are not such a value.
class CryptoVaultEcKeyCodec {
  static const _ecPublicKeyOid = '1.2.840.10045.2.1';
  static const _p256Oid = '1.2.840.10045.3.1.7';
  static const coordinateLength = 32;

  static final ECDomainParameters domain = ECDomainParameters('prime256v1');

  static final _p = BigInt.parse(
    'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff',
    radix: 16,
  );
  static final _b = BigInt.parse(
    '5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b',
    radix: 16,
  );

  static Uint8List encodePublicKey(ECPublicKey key) {
    return ASN1Sequence(elements: [
      _algorithm(),
      ASN1BitString(stringValues: key.Q!.getEncoded(false)),
    ]).encode();
  }

  static Uint8List encodePrivateKey(ECPrivateKey key) {
    final ecKey = ASN1Sequence(elements: [
      ASN1Integer(BigInt.one),
      ASN1OctetString(octets: toFixedBytes(key.d!)),
    ]);
    return ASN1Sequence(elements: [
      ASN1Integer(BigInt.zero),
      _algorithm(),
      ASN1OctetString(octets: ecKey.encode()),
    ]).encode();
  }

  /// The fixed 26-byte start of an X.509 P-256 public key: the sequence, the
  /// algorithm and curve identifiers, and the bit string that holds the point
  /// (RFC 5480). The key is exactly this header and a 65-byte point.
  static final _spkiHeader = Uint8List.fromList([
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, //
    0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, //
    0x07, 0x03, 0x42, 0x00,
  ]);
  static const _pointLength = 1 + 2 * coordinateLength;

  /// Reads an X.509 P-256 public key. Another curve, another length, trailing
  /// bytes, a compressed or hybrid point, a coordinate not below the field
  /// prime and a point off the curve all throw, as in the Kotlin library.
  static ECPublicKey decodePublicKey(Uint8List der) {
    final headerLength = _spkiHeader.length;
    if (der.length != headerLength + _pointLength) {
      throw const FormatException('Not a P-256 public key');
    }
    for (var i = 0; i < headerLength; i++) {
      if (der[i] != _spkiHeader[i]) {
        throw const FormatException('Not a P-256 public key');
      }
    }
    final bytes = der.sublist(headerLength);
    if (bytes[0] != 4) {
      throw const FormatException('Not an uncompressed P-256 point');
    }
    final x = toBigInt(bytes.sublist(1, 1 + coordinateLength));
    final y = toBigInt(bytes.sublist(1 + coordinateLength));
    // Agreeing with a point outside the curve would leak the private key.
    final right = (x * x * x - BigInt.from(3) * x + _b) % _p;
    if (x >= _p || y >= _p || (y * y) % _p != right) {
      throw const FormatException('The point is not on P-256');
    }
    return ECPublicKey(domain.curve.createPoint(x, y), domain);
  }

  static ECPrivateKey decodePrivateKey(Uint8List der) {
    final info = _sequence(der);
    _requireP256(info[1]);
    final ecKey = _sequence((info[2] as ASN1OctetString).octets!);
    final d = toBigInt((ecKey[1] as ASN1OctetString).octets!);
    if (d <= BigInt.zero || d >= domain.n) {
      throw const FormatException('The private key is out of range');
    }
    return ECPrivateKey(d, domain);
  }

  /// `r | s`, 64 bytes, each number padded to 32 bytes.
  static Uint8List encodeSignature(ECSignature signature) => Uint8List.fromList(
        [...toFixedBytes(signature.r), ...toFixedBytes(signature.s)],
      );

  /// Returns `null` unless [raw] is 64 bytes with `r` and `s` in range.
  static ECSignature? decodeSignature(Uint8List raw) {
    if (raw.length != 2 * coordinateLength) return null;
    final r = toBigInt(raw.sublist(0, coordinateLength));
    final s = toBigInt(raw.sublist(coordinateLength));
    for (final value in [r, s]) {
      if (value <= BigInt.zero || value >= domain.n) return null;
    }
    return ECSignature(r, s);
  }

  /// Writes a DER signature, as iOS makes it, as `r | s`. Raw input is
  /// returned unchanged.
  static Uint8List toRawSignature(Uint8List signature) {
    if (signature.length == 2 * coordinateLength) return signature;
    final values = _sequence(signature);
    return encodeSignature(
      ECSignature(
        (values[0] as ASN1Integer).integer!,
        (values[1] as ASN1Integer).integer!,
      ),
    );
  }

  /// Writes the 65-byte point, as iOS returns it, as X.509. Any other input is
  /// returned unchanged.
  static Uint8List toSubjectPublicKeyInfo(Uint8List publicKey) =>
      publicKey.length == _pointLength
          ? Uint8List.fromList([..._spkiHeader, ...publicKey])
          : publicKey;

  static BigInt toBigInt(List<int> bytes) => bytes.fold(
        BigInt.zero,
        (value, byte) => (value << 8) | BigInt.from(byte),
      );

  /// Big-endian, padded to 32 bytes.
  static Uint8List toFixedBytes(BigInt value) {
    var rest = value;
    final bytes = Uint8List(coordinateLength);
    for (var i = coordinateLength - 1; i >= 0; i--) {
      bytes[i] = (rest & BigInt.from(0xff)).toInt();
      rest >>= 8;
    }
    return bytes;
  }

  static ASN1Sequence _algorithm() => ASN1Sequence(elements: [
        ASN1ObjectIdentifier.fromIdentifierString(_ecPublicKeyOid),
        ASN1ObjectIdentifier.fromIdentifierString(_p256Oid),
      ]);

  static List<ASN1Object> _sequence(Uint8List der) =>
      (ASN1Parser(der).nextObject() as ASN1Sequence).elements!;

  static void _requireP256(ASN1Object algorithm) {
    final ids = [
      for (final element in (algorithm as ASN1Sequence).elements!)
        (element as ASN1ObjectIdentifier).objectIdentifierAsString,
    ];
    if (ids.length != 2 || ids[0] != _ecPublicKeyOid || ids[1] != _p256Oid) {
      throw const FormatException('Not a P-256 key');
    }
  }
}
