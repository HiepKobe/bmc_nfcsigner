import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

import '../../models/card_status.dart';
import 'apdu.dart';
import 'bytes.dart';
import 'card_key.dart';

enum KeyWrapAlgorithm {
  /// Bí mật 32 byte bọc bằng RSA PKCS#1 v1.5 (thẻ OpenPGP không có OAEP).
  rsa(0x01),

  /// ECDH với khoá tạm thời trên cùng đường cong.
  ecdh(0x02);

  final int id;
  const KeyWrapAlgorithm(this.id);

  static KeyWrapAlgorithm fromId(int id) => KeyWrapAlgorithm.values.firstWhere(
      (a) => a.id == id,
      orElse: () => throw FormatException('Thuật toán bọc khoá lạ: $id'));
}

/// Blob đã phân tích, chưa mở.
class ParsedWrappedKey {
  final KeyWrapAlgorithm algorithm;

  /// SHA-256 SPKI của khoá giải mã được bọc cho — xem [CardPublicKey.keyId].
  final Uint8List keyId;

  /// RSA: bản mã của bí mật. ECDH: điểm công khai tạm thời (không nén).
  final Uint8List encapsulated;
  final Uint8List nonce;
  final Uint8List ciphertext;

  /// Phần đầu blob (đến hết nonce) — được xác thực như AAD.
  final Uint8List header;

  const ParsedWrappedKey({
    required this.algorithm,
    required this.keyId,
    required this.encapsulated,
    required this.nonce,
    required this.ciphertext,
    required this.header,
  });
}

/// Bọc một khoá ngẫu nhiên (DEK) cho khoá giải mã của thẻ, và mở lại bằng thẻ.
///
/// Mô hình "phong bì": ứng dụng tự sinh DEK, dùng DEK để mã hoá dữ liệu của
/// mình (tệp, CSDL, kho mật khẩu…), rồi bọc DEK bằng khoá công khai của thẻ.
/// **Bọc không cần thẻ**; mở cần thẻ + PIN.
///
/// ```text
/// RSA : secret = random(32); enc = RSA-PKCS1v1.5(pub, secret)
/// ECDH: (e, E) tạm thời;     enc = E; secret = ECDH(e, pub).x
/// KEK = HKDF-SHA256(secret, salt = keyId,
///                   info = "nfcsigner keywrap v1" 00 alg SHA256(enc) ‖ ctx)
/// blob = "NSKW" 01 alg keyId(32) len(enc)(2) enc nonce(12) ‖
///        AES-256-GCM(KEK, nonce, DEK, aad = header ‖ ctx)
/// ```
///
/// [context] là bắt buộc và đi vào cả KDF lẫn AAD. Nó chặn việc lấy blob của
/// mục đích này đem mở ở mục đích khác, và vì thẻ chỉ trả về `secret` (không
/// phải DEK), không có lệnh nào khiến thẻ nhả DEK của ứng dụng khác.
class KeyWrap {
  KeyWrap._();

  static const List<int> _magic = [0x4E, 0x53, 0x4B, 0x57]; // "NSKW"
  static const int _version = 0x01;
  static const int _nonceLength = 12;
  static const int _tagLength = 16;
  static const int _keyIdLength = 32;
  static const int _rsaSecretLength = 32;
  static final Uint8List _label = Uint8List.fromList(utf8.encode('nfcsigner keywrap v1'));

  /// Bọc [dek] cho khoá giải mã [recipient]. Không cần thẻ.
  static Uint8List wrap(
    CardPublicKey recipient,
    Uint8List dek, {
    required String context,
  }) {
    if (dek.isEmpty || dek.length > 0xFFFF) {
      throw ArgumentError('DEK phải dài 1–65535 byte');
    }
    final ctx = _context(context);

    final KeyWrapAlgorithm alg;
    final Uint8List enc;
    final Uint8List secret;
    switch (recipient) {
      case RsaCardPublicKey():
        alg = KeyWrapAlgorithm.rsa;
        secret = Bytes.random(_rsaSecretLength);
        enc = rsaEncrypt(recipient, secret);
      case EcCardPublicKey():
        alg = KeyWrapAlgorithm.ecdh;
        final kem = ecdhEncapsulate(recipient);
        enc = kem.ephemeralPoint;
        secret = kem.sharedSecret;
    }

    final keyId = recipient.keyId;
    final nonce = Bytes.random(_nonceLength);
    final header = Bytes.concat([
      _magic,
      [_version, alg.id],
      keyId,
      Bytes.u16(enc.length),
      enc,
      nonce,
    ]);

    final kek = _deriveKek(secret, alg, keyId, enc, ctx);
    try {
      final ct = _gcm(true, kek, nonce, Bytes.concat([header, ctx]), dek);
      return Bytes.concat([header, ct]);
    } finally {
      Bytes.wipe(secret);
      Bytes.wipe(kek);
    }
  }

  /// Bọc cùng một DEK cho nhiều thẻ (ví dụ thẻ chính + thẻ dự phòng).
  ///
  /// Mất thẻ duy nhất là mất toàn bộ dữ liệu: nên luôn bọc cho ít nhất hai.
  static List<Uint8List> wrapForAll(
    List<CardPublicKey> recipients,
    Uint8List dek, {
    required String context,
  }) {
    if (recipients.isEmpty) throw ArgumentError('Cần ít nhất một người nhận');
    return [for (final r in recipients) wrap(r, dek, context: context)];
  }

  /// Sinh một DEK ngẫu nhiên (mặc định 32 byte — đủ cho AES-256).
  static Uint8List generateKey([int length = 32]) => Bytes.random(length);

  /// Định danh khoá mà blob được bọc cho, hoặc `null` nếu không phải blob.
  static Uint8List? tryKeyIdOf(Uint8List blob) {
    try {
      return parse(blob).keyId;
    } catch (_) {
      return null;
    }
  }

  /// Phân tích blob mà không mở.
  static ParsedWrappedKey parse(Uint8List blob) {
    const fixed = 4 + 1 + 1 + _keyIdLength + 2;
    if (blob.length < fixed + _nonceLength + _tagLength + 1) {
      throw const FormatException('Blob khoá quá ngắn');
    }
    for (var i = 0; i < 4; i++) {
      if (blob[i] != _magic[i]) {
        throw const FormatException('Không phải blob khoá nfcsigner');
      }
    }
    if (blob[4] != _version) {
      throw FormatException('Phiên bản blob khoá không hỗ trợ: ${blob[4]}');
    }
    final alg = KeyWrapAlgorithm.fromId(blob[5]);
    final keyId = Uint8List.sublistView(blob, 6, 6 + _keyIdLength);
    final encLen = Bytes.readU16(blob, 6 + _keyIdLength);
    final encStart = fixed;
    final nonceStart = encStart + encLen;
    final ctStart = nonceStart + _nonceLength;
    if (ctStart + _tagLength + 1 > blob.length) {
      throw const FormatException('Blob khoá bị cắt cụt');
    }
    return ParsedWrappedKey(
      algorithm: alg,
      keyId: Uint8List.fromList(keyId),
      encapsulated: Uint8List.fromList(blob.sublist(encStart, nonceStart)),
      nonce: Uint8List.fromList(blob.sublist(nonceStart, ctStart)),
      ciphertext: Uint8List.fromList(blob.sublist(ctStart)),
      header: Uint8List.fromList(blob.sublist(0, ctStart)),
    );
  }

  /// Mở blob khi đã có cách lấy lại `secret` (thường là thẻ — xem
  /// [OpenPgpCard.unwrapKey]). Tách ra để kiểm thử và để nối với nguồn khoá
  /// riêng khác.
  static Future<Uint8List> open(
    ParsedWrappedKey parsed, {
    required CardPublicKey recipient,
    required String context,
    required Future<Uint8List> Function(Uint8List encapsulated) recoverSecret,
  }) async {
    final ctx = _context(context);
    final expectedAlg = switch (recipient) {
      RsaCardPublicKey() => KeyWrapAlgorithm.rsa,
      EcCardPublicKey() => KeyWrapAlgorithm.ecdh,
    };
    if (parsed.algorithm != expectedAlg) {
      throw const PgpCardException(CardStatus.invalidParameters,
          'Thuật toán blob không khớp khoá của thẻ');
    }
    if (recipient is EcCardPublicKey &&
        parsed.encapsulated.length != recipient.curve.pointLength) {
      throw const PgpCardException(
          CardStatus.invalidParameters, 'Điểm tạm thời sai độ dài');
    }

    final secret = await recoverSecret(parsed.encapsulated);
    if (parsed.algorithm == KeyWrapAlgorithm.rsa &&
        secret.length != _rsaSecretLength) {
      Bytes.wipe(secret);
      throw const PgpCardException(
          CardStatus.integrityError, 'Blob khoá hỏng hoặc bị sửa');
    }
    final kek = _deriveKek(
        secret, parsed.algorithm, parsed.keyId, parsed.encapsulated, ctx);
    try {
      return _gcm(false, kek, parsed.nonce,
          Bytes.concat([parsed.header, ctx]), parsed.ciphertext);
    } on InvalidCipherTextException {
      throw const PgpCardException(CardStatus.integrityError,
          'Không mở được khoá: sai context, hoặc blob hỏng/bị sửa');
    } on ArgumentError {
      throw const PgpCardException(CardStatus.integrityError,
          'Không mở được khoá: sai context, hoặc blob hỏng/bị sửa');
    } finally {
      Bytes.wipe(secret);
      Bytes.wipe(kek);
    }
  }

  // ─── Nguyên thuỷ thô (tương thích định dạng cũ) ──────────────────

  /// RSA PKCS#1 v1.5 bằng khoá công khai — đúng phép mà
  /// [OpenPgpCard.decipherRsa] đảo ngược. Dùng cho định dạng cũ như S-Mail
  /// v2; dữ liệu mới nên dùng [wrap].
  static Uint8List rsaEncrypt(RsaCardPublicKey key, Uint8List data) {
    final engine = PKCS1Encoding(RSAEngine())
      ..init(true, ParametersWithRandom(
          PublicKeyParameter<RSAPublicKey>(key.pcKey), Bytes.secureRandom()));
    if (data.length > engine.inputBlockSize) {
      throw ArgumentError('RSA bọc được tối đa ${engine.inputBlockSize} byte');
    }
    return engine.process(data);
  }

  /// Sinh khoá ECDH tạm thời và bí mật chung với [key] — đúng phép mà
  /// [OpenPgpCard.ecdh] tái tạo phía thẻ.
  static ({Uint8List ephemeralPoint, Uint8List sharedSecret}) ecdhEncapsulate(
      EcCardPublicKey key) {
    final domain = key.curve.domain;
    final gen = ECKeyGenerator()
      ..init(ParametersWithRandom(
          ECKeyGeneratorParameters(domain), Bytes.secureRandom()));
    final pair = gen.generateKeyPair();
    final eph = pair.publicKey as ECPublicKey;
    final agreement = ECDHBasicAgreement()..init(pair.privateKey as ECPrivateKey);
    final z = agreement.calculateAgreement(key.pcKey);
    return (
      ephemeralPoint: eph.Q!.getEncoded(false),
      sharedSecret: Bytes.bigIntToBytes(z, key.curve.fieldBytes),
    );
  }

  // ─── Nội bộ ──────────────────────────────────────────────────────

  static Uint8List _context(String context) {
    final b = Uint8List.fromList(utf8.encode(context));
    if (b.isEmpty || b.length > 1024) {
      throw ArgumentError('context phải dài 1–1024 byte (UTF-8)');
    }
    return Bytes.concat([Bytes.u16(b.length), b]);
  }

  static Uint8List _deriveKek(Uint8List secret, KeyWrapAlgorithm alg,
      Uint8List keyId, Uint8List enc, Uint8List ctx) {
    final info = Bytes.concat([
      _label,
      [0x00, alg.id],
      SHA256Digest().process(enc),
      ctx,
    ]);
    final hkdf = HKDFKeyDerivator(SHA256Digest())
      ..init(HkdfParameters(secret, 32, keyId, info));
    final out = Uint8List(32);
    hkdf.deriveKey(null, 0, out, 0);
    return out;
  }

  static Uint8List _gcm(bool encrypt, Uint8List key, Uint8List nonce,
      Uint8List aad, Uint8List input) {
    final cipher = GCMBlockCipher(AESEngine())
      ..init(encrypt, AEADParameters(KeyParameter(key), 128, nonce, aad));
    return cipher.process(input);
  }
}
