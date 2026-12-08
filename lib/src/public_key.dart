import 'dart:typed_data';

import 'pdf/cms.dart' show Der, DerElement, RsaVerifier;

/// Loại khóa công khai trong chứng thư.
enum PublicKeyAlgorithm { rsa, ec, unknown }

/// Khóa công khai đọc từ chứng thư X.509 (SubjectPublicKeyInfo).
class PublicKeyInfo {
  PublicKeyInfo._(this.algorithm, this.encoded,
      {this.rsaModulus, this.rsaExponent, this.ecCurve, this.ecPoint});

  /// Đọc khóa công khai của [certificate] (DER). Ném [FormatException] nếu
  /// chứng thư không đọc được.
  factory PublicKeyInfo.fromCertificate(Uint8List certificate) {
    final tbs = DerElement.read(certificate, 0).children().first.children();
    final i = tbs[0].tag == 0xA0 ? 1 : 0;
    // serial, signature, issuer, validity, subject, subjectPublicKeyInfo
    return PublicKeyInfo.fromSpki(tbs[i + 5].encoded);
  }

  /// Đọc SubjectPublicKeyInfo (DER).
  factory PublicKeyInfo.fromSpki(Uint8List spkiDer) {
    final spki = DerElement.read(spkiDer, 0);
    final parts = spki.children();
    final alg = parts[0].children();
    final algOid = _hex(alg[0].content);
    final bits = parts[1].content; // byte đầu: số bit thừa (0)
    final key = Uint8List.sublistView(bits, 1);
    final encoded = Uint8List.fromList(spki.encoded);
    if (algOid == _oidRsa) {
      final rsa = DerElement.read(Uint8List.fromList(key), 0).children();
      return PublicKeyInfo._(PublicKeyAlgorithm.rsa, encoded,
          rsaModulus: _toBigInt(rsa[0].content), rsaExponent: _toBigInt(rsa[1].content));
    }
    if (algOid == _oidEcPublicKey) {
      final curve = alg.length > 1 && alg[1].tag == 0x06 ? _curvesByOid[_hex(alg[1].content)] : null;
      return PublicKeyInfo._(PublicKeyAlgorithm.ec, encoded,
          ecCurve: curve, ecPoint: Uint8List.fromList(key));
    }
    return PublicKeyInfo._(PublicKeyAlgorithm.unknown, encoded);
  }

  final PublicKeyAlgorithm algorithm;

  /// SubjectPublicKeyInfo (DER), dùng được với các thư viện mật mã khác.
  final Uint8List encoded;

  final BigInt? rsaModulus;
  final BigInt? rsaExponent;

  /// Đường cong EC (`null` nếu không phải khóa EC hoặc đường cong chưa hỗ trợ).
  final EcCurve? ecCurve;

  /// Điểm công khai EC dạng không nén `04 || X || Y`.
  final Uint8List? ecPoint;

  /// Độ dài khóa (bit): modulus RSA hoặc kích thước đường cong EC.
  int? get keySizeBits => switch (algorithm) {
        PublicKeyAlgorithm.rsa => rsaModulus!.bitLength,
        PublicKeyAlgorithm.ec => ecCurve?.bits,
        PublicKeyAlgorithm.unknown => null,
      };

  static const _oidRsa = '2a864886f70d010101';
  static const _oidEcPublicKey = '2a8648ce3d0201';
  static final _curvesByOid = {
    '2a8648ce3d030107': EcCurve.p256,
    '2b81040022': EcCurve.p384,
  };
}

/// Đường cong EC hỗ trợ (NIST P-256, P-384).
class EcCurve {
  EcCurve._(this.name, this.bits, String p, String a, String b, String gx, String gy, String n)
      : p = BigInt.parse(p, radix: 16),
        a = BigInt.parse(a, radix: 16),
        b = BigInt.parse(b, radix: 16),
        gx = BigInt.parse(gx, radix: 16),
        gy = BigInt.parse(gy, radix: 16),
        n = BigInt.parse(n, radix: 16);

  final String name;
  final int bits;
  final BigInt p, a, b, gx, gy, n;

  /// Số byte của mỗi thành phần r, s (và X, Y).
  int get byteLength => (bits + 7) ~/ 8;

  static final p256 = EcCurve._(
    'P-256',
    256,
    'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff',
    'ffffffff00000001000000000000000000000000fffffffffffffffffffffffc',
    '5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b',
    '6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296',
    '4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5',
    'ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551',
  );

  static final p384 = EcCurve._(
    'P-384',
    384,
    'fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff',
    'fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc',
    'b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef',
    'aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7',
    '3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f',
    'ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973',
  );

  bool isOnCurve(BigInt x, BigInt y) =>
      (y * y - (x * x * x + a * x + b)) % p == BigInt.zero;
}

/// Chuyển đổi định dạng chữ ký ECDSA.
class EcdsaSignature {
  const EcdsaSignature._();

  /// `r || s` (mỗi phần [byteLength] byte, như PKCS#11 trả về) → DER
  /// `SEQUENCE { INTEGER r, INTEGER s }` (dùng trong CMS).
  static Uint8List rawToDer(Uint8List raw) {
    if (raw.isEmpty || raw.length.isOdd) {
      throw const FormatException('Chữ ký ECDSA dạng r||s không hợp lệ');
    }
    final half = raw.length ~/ 2;
    return Der.seq([_derInt(raw.sublist(0, half)), _derInt(raw.sublist(half))]);
  }

  /// DER → `r || s`, mỗi phần [byteLength] byte (dùng trong XML-DSig).
  static Uint8List derToRaw(Uint8List der, int byteLength) {
    final (r, s) = parse(der);
    return Uint8List.fromList([..._fixed(r, byteLength), ..._fixed(s, byteLength)]);
  }

  /// Đọc (r, s) từ DER.
  static (BigInt, BigInt) parse(Uint8List der) {
    final seq = DerElement.read(der, 0);
    if (seq.tag != 0x30 || seq.end != der.length) {
      throw const FormatException('Chữ ký ECDSA không phải DER');
    }
    final parts = seq.children();
    if (parts.length != 2 || parts[0].tag != 0x02 || parts[1].tag != 0x02) {
      throw const FormatException('Chữ ký ECDSA không phải DER');
    }
    return (_toBigInt(parts[0].content), _toBigInt(parts[1].content));
  }

  /// Nhận chữ ký dạng r||s hoặc DER, trả về DER.
  static Uint8List normalizeToDer(Uint8List sig, EcCurve curve) {
    if (sig.length == 2 * curve.byteLength) return rawToDer(sig);
    parse(sig); // ném lỗi nếu không phải DER hợp lệ
    return sig;
  }

  static Uint8List _derInt(List<int> magnitude) {
    var i = 0;
    while (i < magnitude.length - 1 && magnitude[i] == 0) {
      i++;
    }
    final v = magnitude.sublist(i);
    return Der.tlv(0x02, v[0] & 0x80 != 0 ? [0, ...v] : v);
  }

  static List<int> _fixed(BigInt v, int len) {
    final out = List<int>.filled(len, 0);
    var x = v;
    for (var i = len - 1; i >= 0 && x > BigInt.zero; i--) {
      out[i] = (x & BigInt.from(0xFF)).toInt();
      x >>= 8;
    }
    if (x > BigInt.zero) throw const FormatException('Giá trị ECDSA quá lớn');
    return out;
  }
}

/// Kiểm tra chữ ký trên DigestInfo bằng khóa công khai của chứng thư: RSA
/// PKCS#1 v1.5, hoặc ECDSA (P-256/P-384) trên hash nằm trong DigestInfo.
class SignatureVerifier {
  const SignatureVerifier._();

  /// [signature]: RSA là chuỗi bằng độ dài modulus; ECDSA nhận r||s hoặc DER.
  static bool verify({
    required Uint8List certificate,
    required Uint8List digestInfo,
    required Uint8List signature,
  }) {
    final key = PublicKeyInfo.fromCertificate(certificate);
    switch (key.algorithm) {
      case PublicKeyAlgorithm.rsa:
        return RsaVerifier.verify(
            certificate: certificate, digestInfo: digestInfo, signature: signature);
      case PublicKeyAlgorithm.ec:
        final curve = key.ecCurve;
        if (curve == null) throw const FormatException('Đường cong EC chưa được hỗ trợ');
        try {
          final der = EcdsaSignature.normalizeToDer(signature, curve);
          final (r, s) = EcdsaSignature.parse(der);
          return _verifyEcdsa(curve, key.ecPoint!, hashFromDigestInfo(digestInfo), r, s);
        } on FormatException {
          return false;
        }
      case PublicKeyAlgorithm.unknown:
        throw const FormatException('Chứng thư dùng loại khóa chưa được hỗ trợ');
    }
  }

  /// Hash nằm trong DigestInfo (OCTET STRING cuối).
  static Uint8List hashFromDigestInfo(Uint8List digestInfo) {
    final parts = DerElement.read(digestInfo, 0).children();
    if (parts.length != 2 || parts[1].tag != 0x04) {
      throw const FormatException('DigestInfo không hợp lệ');
    }
    return Uint8List.fromList(parts[1].content);
  }

  static bool _verifyEcdsa(EcCurve c, Uint8List point, Uint8List hash, BigInt r, BigInt s) {
    final len = c.byteLength;
    if (point.length != 1 + 2 * len || point[0] != 0x04) return false;
    final qx = _toBigInt(point.sublist(1, 1 + len));
    final qy = _toBigInt(point.sublist(1 + len));
    if (!c.isOnCurve(qx, qy)) return false;
    if (r <= BigInt.zero || r >= c.n || s <= BigInt.zero || s >= c.n) return false;

    var e = _toBigInt(hash);
    final hashBits = hash.length * 8;
    if (hashBits > c.n.bitLength) e >>= hashBits - c.n.bitLength;

    final w = s.modInverse(c.n);
    final u1 = (e * w) % c.n;
    final u2 = (r * w) % c.n;
    final p = _add(c, _mul(c, u1, (c.gx, c.gy)), _mul(c, u2, (qx, qy)));
    if (p == null) return false;
    return p.$1 % c.n == r;
  }

  // Điểm affine; null là điểm vô cực.
  static (BigInt, BigInt)? _add(EcCurve c, (BigInt, BigInt)? p1, (BigInt, BigInt)? p2) {
    if (p1 == null) return p2;
    if (p2 == null) return p1;
    final (x1, y1) = p1;
    final (x2, y2) = p2;
    BigInt l;
    if (x1 == x2) {
      if ((y1 + y2) % c.p == BigInt.zero) return null;
      l = (BigInt.from(3) * x1 * x1 + c.a) * (BigInt.two * y1).modInverse(c.p) % c.p;
    } else {
      l = (y2 - y1) * ((x2 - x1) % c.p).modInverse(c.p) % c.p;
    }
    final x3 = (l * l - x1 - x2) % c.p;
    final y3 = (l * (x1 - x3) - y1) % c.p;
    return (x3, y3);
  }

  static (BigInt, BigInt)? _mul(EcCurve c, BigInt k, (BigInt, BigInt) p) {
    (BigInt, BigInt)? result;
    (BigInt, BigInt)? addend = p;
    var n = k;
    while (n > BigInt.zero) {
      if (n.isOdd) result = _add(c, result, addend);
      addend = _add(c, addend, addend);
      n >>= 1;
    }
    return result;
  }
}

BigInt _toBigInt(List<int> bytes) {
  var r = BigInt.zero;
  for (final b in bytes) {
    r = (r << 8) | BigInt.from(b);
  }
  return r;
}

String _hex(List<int> bytes) => bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
