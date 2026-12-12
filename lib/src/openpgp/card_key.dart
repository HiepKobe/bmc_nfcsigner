import 'dart:typed_data';

import 'package:pointycastle/ecc/ecc_fp.dart' as fp;
import 'package:pointycastle/export.dart';

import 'bytes.dart';
import 'tlv.dart';

/// Ba khe khoá của thẻ OpenPGP.
enum CardKeySlot {
  /// Khoá ký (PSO:COMPUTE DIGITAL SIGNATURE). Cần PIN chế độ 0x81.
  signature(crt: 0xB6, attributesTag: 0xC1, fingerprintIndex: 0),

  /// Khoá giải mã (PSO:DECIPHER — RSA hoặc ECDH). Cần PIN chế độ 0x82.
  decryption(crt: 0xB8, attributesTag: 0xC2, fingerprintIndex: 1),

  /// Khoá xác thực (INTERNAL AUTHENTICATE). Cần PIN chế độ 0x82.
  authentication(crt: 0xA4, attributesTag: 0xC3, fingerprintIndex: 2);

  /// Control Reference Template dùng trong GENERATE ASYMMETRIC KEY PAIR.
  final int crt;

  /// Tag DO thuộc tính thuật toán của khe.
  final int attributesTag;

  /// Vị trí của khe trong DO C5 (3 vân tay 20 byte).
  final int fingerprintIndex;

  /// Occurrence của chứng thư (DO 7F21) của khe này trong SELECT DATA
  /// (OpenPGP 3.x: AUT = 0, DEC = 1, SIG = 2).
  int get certificateOccurrence => switch (this) {
        CardKeySlot.authentication => 0,
        CardKeySlot.decryption => 1,
        CardKeySlot.signature => 2,
      };

  const CardKeySlot({
    required this.crt,
    required this.attributesTag,
    required this.fingerprintIndex,
  });
}

/// Hàm băm dùng khi ký.
enum HashAlgorithm {
  sha256(32, [
    0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, //
    0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
  ]),
  sha384(48, [
    0x30, 0x41, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, //
    0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30,
  ]),
  sha512(64, [
    0x30, 0x51, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, //
    0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40,
  ]);

  /// Độ dài giá trị băm (byte).
  final int length;

  /// Tiền tố DER của `DigestInfo` cho chữ ký RSA PKCS#1 v1.5.
  final List<int> _digestInfoPrefix;

  const HashAlgorithm(this.length, this._digestInfoPrefix);

  Digest newDigest() => switch (this) {
        HashAlgorithm.sha256 => SHA256Digest(),
        HashAlgorithm.sha384 => SHA384Digest(),
        HashAlgorithm.sha512 => SHA512Digest(),
      };

  Uint8List hash(List<int> data) =>
      newDigest().process(Uint8List.fromList(data));

  /// `DigestInfo` = tiền tố DER ‖ giá trị băm. Thẻ OpenPGP không tự băm và
  /// không tự thêm tiền tố: PSO:CDS với RSA nhận đúng cấu trúc này.
  Uint8List digestInfo(Uint8List digest) {
    if (digest.length != length) {
      throw ArgumentError('Giá trị băm ${name.toUpperCase()} phải dài '
          '$length byte, nhận ${digest.length}');
    }
    return Bytes.concat([_digestInfoPrefix, digest]);
  }

  static HashAlgorithm forDigestLength(int len) => switch (len) {
        32 => HashAlgorithm.sha256,
        48 => HashAlgorithm.sha384,
        64 => HashAlgorithm.sha512,
        _ => throw ArgumentError('Không có hàm băm nào dài $len byte'),
      };
}

/// Đường cong elliptic mà applet smartpgp hỗ trợ.
enum CardCurve {
  p256('P-256', 'secp256r1', 32, [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
  p384('P-384', 'secp384r1', 48, [0x2B, 0x81, 0x04, 0x00, 0x22]),
  p521('P-521', 'secp521r1', 66, [0x2B, 0x81, 0x04, 0x00, 0x23]),
  brainpoolP256r1('brainpoolP256r1', 'brainpoolp256r1', 32,
      [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07]),
  brainpoolP384r1('brainpoolP384r1', 'brainpoolp384r1', 48,
      [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B]),
  brainpoolP512r1('brainpoolP512r1', 'brainpoolp512r1', 64,
      [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0D]);

  final String displayName;
  final String _pcName;

  /// Độ dài một toạ độ (byte) — cũng là độ dài bí mật ECDH.
  final int fieldBytes;

  /// OID đã mã hoá, không có tag 06 và độ dài (đúng dạng trong DO C1/C2/C3).
  final List<int> oid;

  const CardCurve(this.displayName, this._pcName, this.fieldBytes, this.oid);

  ECDomainParameters get domain => ECDomainParameters(_pcName);

  /// Độ dài điểm không nén: 04 ‖ X ‖ Y.
  int get pointLength => 1 + 2 * fieldBytes;

  /// Hàm băm tương xứng độ an toàn của đường cong.
  HashAlgorithm get defaultHash => switch (fieldBytes) {
        <= 32 => HashAlgorithm.sha256,
        <= 48 => HashAlgorithm.sha384,
        _ => HashAlgorithm.sha512,
      };

  static CardCurve? fromOid(List<int> oid) {
    for (final c in CardCurve.values) {
      if (Bytes.constantTimeEquals(c.oid, oid)) return c;
    }
    return null;
  }
}

/// Thuộc tính thuật toán của một khe khoá (DO C1/C2/C3).
sealed class CardAlgorithm {
  const CardAlgorithm();

  /// Phân tích DO thuộc tính thuật toán theo OpenPGP Card 3.4 §4.4.3.9.
  static CardAlgorithm parse(Uint8List attr) {
    if (attr.isEmpty) return UnknownAlgorithm(attr);
    switch (attr[0]) {
      case 0x01:
        if (attr.length < 5) return UnknownAlgorithm(attr);
        return RsaAlgorithm(
          modulusBits: Bytes.readU16(attr, 1),
          exponentBits: Bytes.readU16(attr, 3),
          importFormat: attr.length > 5 ? attr[5] : 0,
        );
      case 0x12:
      case 0x13:
      case 0x16:
        // Byte FF cuối báo "nhập khoá kèm khoá công khai" — không thuộc OID.
        final end = attr.last == 0xFF ? attr.length - 1 : attr.length;
        final oid = Uint8List.sublistView(attr, 1, end);
        final curve = CardCurve.fromOid(oid);
        if (curve == null || attr[0] == 0x16) return UnknownAlgorithm(attr);
        return EcAlgorithm(
          curve: curve,
          usage: attr[0] == 0x12 ? EcUsage.ecdh : EcUsage.ecdsa,
        );
      default:
        return UnknownAlgorithm(attr);
    }
  }
}

class RsaAlgorithm extends CardAlgorithm {
  final int modulusBits;
  final int exponentBits;

  /// 0 = chuẩn, 1 = chuẩn kèm modulus, 2 = CRT, 3 = CRT kèm modulus.
  final int importFormat;

  const RsaAlgorithm({
    required this.modulusBits,
    required this.exponentBits,
    this.importFormat = 0,
  });

  @override
  String toString() => 'RSA-$modulusBits';
}

enum EcUsage { ecdsa, ecdh }

class EcAlgorithm extends CardAlgorithm {
  final CardCurve curve;
  final EcUsage usage;

  const EcAlgorithm({required this.curve, required this.usage});

  @override
  String toString() =>
      '${usage == EcUsage.ecdh ? 'ECDH' : 'ECDSA'} ${curve.displayName}';
}

/// Thuật toán thư viện chưa hỗ trợ (ví dụ EdDSA/X25519, đường cong lạ).
class UnknownAlgorithm extends CardAlgorithm {
  final Uint8List raw;
  const UnknownAlgorithm(this.raw);

  @override
  String toString() => 'Unknown(${Bytes.hex(raw)})';
}

/// Khoá công khai đọc từ thẻ.
sealed class CardPublicKey {
  const CardPublicKey();

  /// SubjectPublicKeyInfo (DER) — dạng chuẩn để đưa vào X.509, JWK, KDS…
  Uint8List get spkiDer;

  /// Định danh khoá: SHA-256 của [spkiDer].
  ///
  /// Không phải vân tay OpenPGP (cần cả thời điểm tạo khoá, mà thẻ chỉ có nếu
  /// đơn vị phát hành đã ghi). SHA-256 của SPKI thì ai cầm khoá công khai cũng
  /// tính lại được, trên mọi nền tảng, mà không cần biết gì về thẻ.
  Uint8List get keyId => SHA256Digest().process(spkiDer);

  String get keyIdHex => Bytes.hex(keyId);

  /// Xác minh chữ ký trên [message] — băm bằng [hash] rồi kiểm.
  bool verify(List<int> message, Uint8List signature,
          {HashAlgorithm hash = HashAlgorithm.sha256}) =>
      verifyDigest(hash.hash(message), signature);

  /// Xác minh chữ ký trên một giá trị băm có sẵn. Trả `false` cho mọi trường
  /// hợp không hợp lệ thay vì ném lỗi.
  bool verifyDigest(Uint8List digest, Uint8List signature);

  /// Đọc nội dung DO `7F49` mà thẻ trả về cho GENERATE ASYMMETRIC KEY PAIR.
  static CardPublicKey fromCardDo(Uint8List data, CardAlgorithm algorithm) {
    final top = Tlv.parseAll(data);
    final pk = Tlv.findIn(top, 0x7F49);
    if (pk == null) throw const FormatException('Thiếu DO 7F49');
    final parts = pk.children;
    switch (algorithm) {
      case RsaAlgorithm():
        final n = Tlv.findIn(parts, 0x81);
        final e = Tlv.findIn(parts, 0x82);
        if (n == null || e == null) {
          throw const FormatException('Khoá RSA thiếu modulus/exponent');
        }
        return RsaCardPublicKey(
          modulus: Bytes.bytesToBigInt(n.value),
          exponent: Bytes.bytesToBigInt(e.value),
        );
      case EcAlgorithm(:final curve):
        final w = Tlv.findIn(parts, 0x86);
        if (w == null) throw const FormatException('Khoá EC thiếu điểm 86');
        return EcCardPublicKey(curve: curve, point: Uint8List.fromList(w.value));
      case UnknownAlgorithm():
        throw UnsupportedError('Thuật toán khoá chưa được hỗ trợ: $algorithm');
    }
  }

  /// Đọc lại từ [spkiDer] — để ứng dụng lưu khoá rồi nạp lại không cần thẻ.
  static CardPublicKey fromSpki(Uint8List der) {
    final spki = Tlv.parseAll(der);
    if (spki.length != 1 || spki.first.tag != 0x30) {
      throw const FormatException('SPKI không hợp lệ');
    }
    final parts = spki.first.children;
    if (parts.length != 2 || parts[0].tag != 0x30 || parts[1].tag != 0x03) {
      throw const FormatException('SPKI không hợp lệ');
    }
    final algId = parts[0].children;
    final keyBits = Uint8List.sublistView(parts[1].value, 1);
    final algOid = algId.first.value;
    if (Bytes.constantTimeEquals(algOid, _rsaEncryptionOid)) {
      final seq = Tlv.parseAll(keyBits).first.children;
      return RsaCardPublicKey(
        modulus: Bytes.bytesToBigInt(seq[0].value),
        exponent: Bytes.bytesToBigInt(seq[1].value),
      );
    }
    if (Bytes.constantTimeEquals(algOid, _ecPublicKeyOid)) {
      final curve = CardCurve.fromOid(algId[1].value);
      if (curve == null) throw const FormatException('Đường cong lạ');
      return EcCardPublicKey(curve: curve, point: Uint8List.fromList(keyBits));
    }
    throw const FormatException('Thuật toán SPKI lạ');
  }

  static const _rsaEncryptionOid = [
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, //
  ];
  static const _ecPublicKeyOid = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
}

class RsaCardPublicKey extends CardPublicKey {
  final BigInt modulus;
  final BigInt exponent;

  RsaCardPublicKey({required this.modulus, required this.exponent}) {
    // Khoá suy biến làm mọi lớp bảo vệ phía trên thành vô nghĩa: e=1 thì bản
    // mã chính là bản rõ, modulus chẵn hoặc quá ngắn thì phân tích được.
    if (exponent < BigInt.from(3) || exponent.isEven) {
      throw ArgumentError('Số mũ công khai RSA không hợp lệ');
    }
    if (modulus.isEven || modulus.bitLength < 2048) {
      throw ArgumentError('Modulus RSA không hợp lệ hoặc ngắn hơn 2048 bit');
    }
  }

  int get bits => modulus.bitLength;
  int get modulusBytes => (modulus.bitLength + 7) >> 3;

  RSAPublicKey get pcKey => RSAPublicKey(modulus, exponent);

  @override
  Uint8List get spkiDer => Der.sequence([
        Der.sequence([
          Der.oid(CardPublicKey._rsaEncryptionOid),
          Der.nullValue(),
        ]),
        Der.bitString(Der.sequence([Der.integer(modulus), Der.integer(exponent)])),
      ]);

  @override
  bool verifyDigest(Uint8List digest, Uint8List signature) {
    try {
      final hash = HashAlgorithm.forDigestLength(digest.length);
      // RSASigner tự băm thông điệp, nên ta tự dựng lại phép kiểm PKCS#1 v1.5:
      // giải chữ ký bằng khoá công khai rồi so với DigestInfo mong đợi.
      final engine = PKCS1Encoding(RSAEngine())
        ..init(false, PublicKeyParameter<RSAPublicKey>(pcKey));
      if (signature.length != modulusBytes) return false;
      final recovered = engine.process(signature);
      return Bytes.constantTimeEquals(recovered, hash.digestInfo(digest));
    } catch (_) {
      return false;
    }
  }

  @override
  String toString() => 'RSA-$bits($keyIdHex)';
}

class EcCardPublicKey extends CardPublicKey {
  final CardCurve curve;

  /// Điểm không nén 04 ‖ X ‖ Y.
  final Uint8List point;

  EcCardPublicKey({required this.curve, required this.point}) {
    if (point.length != curve.pointLength || point[0] != 0x04) {
      throw ArgumentError('Điểm ${curve.displayName} phải ở dạng không nén '
          '(${curve.pointLength} byte), nhận ${point.length}');
    }
    // decodePoint không kiểm điểm có nằm trên đường cong; dùng một điểm ngoài
    // đường cong cho ECDH là mở đường cho tấn công invalid-curve.
    final q = curve.domain.curve.decodePoint(point);
    if (q == null || q.isInfinity || !_onCurve(q)) {
      throw ArgumentError('Điểm không nằm trên ${curve.displayName}');
    }
  }

  bool _onCurve(ECPoint q) {
    final c = curve.domain.curve;
    if (c is! fp.ECCurve) return false;
    final x = q.x!.toBigInteger()!;
    final y = q.y!.toBigInteger()!;
    final p = c.q!;
    final a = c.a!.toBigInteger()!;
    final b = c.b!.toBigInteger()!;
    return (y * y - (x * x * x + a * x + b)) % p == BigInt.zero;
  }

  ECPublicKey get pcKey =>
      ECPublicKey(curve.domain.curve.decodePoint(point), curve.domain);

  @override
  Uint8List get spkiDer => Der.sequence([
        Der.sequence([
          Der.oid(CardPublicKey._ecPublicKeyOid),
          Der.oid(curve.oid),
        ]),
        Der.bitString(point),
      ]);

  @override
  bool verifyDigest(Uint8List digest, Uint8List signature) {
    try {
      final n = curve.fieldBytes;
      final BigInt r;
      final BigInt s;
      if (signature.length == 2 * n) {
        r = Bytes.bytesToBigInt(signature.sublist(0, n));
        s = Bytes.bytesToBigInt(signature.sublist(n));
      } else {
        final seq = Tlv.parseAll(signature).single.children;
        r = Bytes.bytesToBigInt(seq[0].value);
        s = Bytes.bytesToBigInt(seq[1].value);
      }
      final signer = ECDSASigner()
        ..init(false, PublicKeyParameter<ECPublicKey>(pcKey));
      return signer.verifySignature(digest, ECSignature(r, s));
    } catch (_) {
      return false;
    }
  }

  @override
  String toString() => '${curve.displayName}($keyIdHex)';
}

/// Chuyển đổi định dạng chữ ký ECDSA.
class EcdsaSignature {
  EcdsaSignature._();

  /// r ‖ s (định dạng thẻ OpenPGP, JWS) → DER `SEQUENCE { r, s }` (X.509,
  /// CMS/PAdES, TLS).
  static Uint8List rawToDer(Uint8List raw) {
    if (raw.isEmpty || raw.length.isOdd) {
      throw ArgumentError('Chữ ký ECDSA thô phải có độ dài chẵn');
    }
    final half = raw.length ~/ 2;
    return Der.sequence([
      Der.integer(Bytes.bytesToBigInt(raw.sublist(0, half))),
      Der.integer(Bytes.bytesToBigInt(raw.sublist(half))),
    ]);
  }

  /// DER → r ‖ s với mỗi nửa dài [fieldBytes].
  static Uint8List derToRaw(Uint8List der, int fieldBytes) {
    final seq = Tlv.parseAll(der).single.children;
    return Bytes.concat([
      Bytes.bigIntToBytes(Bytes.bytesToBigInt(seq[0].value), fieldBytes),
      Bytes.bigIntToBytes(Bytes.bytesToBigInt(seq[1].value), fieldBytes),
    ]);
  }
}
