import 'dart:typed_data';

import 'package:pointycastle/asn1.dart';
import 'package:pointycastle/export.dart';

/// DER encoding of RSA keys: X.509 for public keys, PKCS#8 for private keys.
///
/// The decoders throw when the bytes are not such a key.
class CryptoVaultRsaKeyCodec {
  static const _rsaEncryptionOid = '1.2.840.113549.1.1.1';

  static Uint8List encodePublicKey(RSAPublicKey key) {
    final rsaKey = ASN1Sequence(elements: [
      ASN1Integer(key.modulus),
      ASN1Integer(key.publicExponent),
    ]);
    return ASN1Sequence(elements: [
      _algorithm(),
      ASN1BitString(stringValues: rsaKey.encode()),
    ]).encode();
  }

  static Uint8List encodePrivateKey(RSAPrivateKey key) {
    final d = key.privateExponent!;
    final p = key.p!;
    final q = key.q!;
    final rsaKey = ASN1Sequence(elements: [
      ASN1Integer(BigInt.zero),
      ASN1Integer(key.modulus),
      ASN1Integer(key.publicExponent),
      ASN1Integer(d),
      ASN1Integer(p),
      ASN1Integer(q),
      ASN1Integer(d % (p - BigInt.one)),
      ASN1Integer(d % (q - BigInt.one)),
      ASN1Integer(q.modInverse(p)),
    ]);
    return ASN1Sequence(elements: [
      ASN1Integer(BigInt.zero),
      _algorithm(),
      ASN1OctetString(octets: rsaKey.encode()),
    ]).encode();
  }

  /// Returns X.509 for a PKCS#1 `RSAPublicKey`, and any other input unchanged.
  static Uint8List toSubjectPublicKeyInfo(Uint8List der) {
    final elements = _sequence(der);
    if (elements[0] is! ASN1Integer) return der;
    return encodePublicKey(
      RSAPublicKey(_integer(elements[0]), _integer(elements[1])),
    );
  }

  static RSAPublicKey decodePublicKey(Uint8List der) {
    final info = _sequence(der);
    _requireRsa(info[0]);
    final bits = (info[1] as ASN1BitString).stringValues!;
    final rsaKey = _sequence(Uint8List.fromList(bits));
    return RSAPublicKey(_integer(rsaKey[0]), _integer(rsaKey[1]));
  }

  static RSAPrivateKey decodePrivateKey(Uint8List der) {
    final info = _sequence(der);
    _requireRsa(info[1]);
    final rsaKey = _sequence((info[2] as ASN1OctetString).octets!);
    // The public exponent is not passed on: PointyCastle only accepts the one
    // computed modulo phi(n), which differs from that of many valid keys.
    return RSAPrivateKey(
      _integer(rsaKey[1]),
      _integer(rsaKey[3]),
      _integer(rsaKey[4]),
      _integer(rsaKey[5]),
    );
  }

  static ASN1Sequence _algorithm() => ASN1Sequence(elements: [
        ASN1ObjectIdentifier.fromIdentifierString(_rsaEncryptionOid),
        ASN1Null(),
      ]);

  static List<ASN1Object> _sequence(Uint8List der) =>
      (ASN1Parser(der).nextObject() as ASN1Sequence).elements!;

  static BigInt _integer(ASN1Object object) => (object as ASN1Integer).integer!;

  static void _requireRsa(ASN1Object algorithm) {
    final oid = (algorithm as ASN1Sequence).elements![0];
    if ((oid as ASN1ObjectIdentifier).objectIdentifierAsString !=
        _rsaEncryptionOid) {
      throw const FormatException('Not an RSA key');
    }
  }
}
