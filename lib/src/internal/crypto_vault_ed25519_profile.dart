import 'dart:typed_data';

/// The two checks of the strict Ed25519 verification profile that the
/// `cryptography` package does not make. The vector file shows the gap: a
/// signature with R as the identity and S as 0 verifies under a small-order key
/// for some messages.
///
/// The values and the rules are the ones in the Kotlin library
/// (`Ed25519Ops.SMALL_ORDER_POINTS`) and the Swift library
/// (`Ed25519Verification`). Both libraries pass the same vector file.
class CryptoVaultEd25519Profile {
  CryptoVaultEd25519Profile._();

  /// The eight points of order 1, 2, 4 and 8 in their canonical encoding.
  static final List<Uint8List> _smallOrderPoints = [
    '0100000000000000000000000000000000000000000000000000000000000000',
    'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
    '0000000000000000000000000000000000000000000000000000000000000000',
    '0000000000000000000000000000000000000000000000000000000000000080',
    'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
    'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
    '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
    '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
  ].map(_hex).toList();

  /// The field prime `2^255 - 19`, 32 bytes little-endian.
  static final Uint8List _prime = _hex(
    'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  );

  /// `true` when a 32-byte point is one of the small-order points.
  static bool isSmallOrder(List<int> point) => _smallOrderPoints.any(
        (small) => _equal(small, point),
      );

  /// `true` when `y` of a 32-byte point is below the field prime. A larger `y`
  /// is a second encoding of a point and is refused (RFC 8032, section 5.1.3).
  static bool isCanonical(List<int> point) {
    for (var i = 31; i >= 0; i--) {
      final value = i == 31 ? point[i] & 0x7f : point[i];
      if (value != _prime[i]) return value < _prime[i];
    }
    return false;
  }

  static bool _equal(List<int> a, List<int> b) {
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }

  static Uint8List _hex(String value) => Uint8List.fromList(
        List.generate(
          value.length ~/ 2,
          (i) => int.parse(value.substring(i * 2, i * 2 + 2), radix: 16),
        ),
      );
}
