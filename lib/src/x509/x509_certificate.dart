import 'dart:convert';
import 'dart:typed_data';

import '../openpgp/bytes.dart';
import '../openpgp/card_key.dart';
import '../pqc/mldsa.dart';
import '../pqc/pqc_card.dart' show MlDsaPublicKey;
import 'der.dart';

/// Chứng thư X.509 — đọc những trường cần cho việc ký và kiểm chữ ký, với
/// khoá RSA, EC và **ML-DSA** (RFC 9881).
///
/// Đây không phải bộ kiểm chuỗi tin cậy đầy đủ: [verifySignature] chỉ kiểm
/// chữ ký của một chứng thư bằng khoá của bên cấp. Ràng buộc tên, chính
/// sách, thu hồi… thuộc về tầng ứng dụng.
class X509Certificate {
  /// Toàn bộ chứng thư (DER).
  final Uint8List der;

  late final Uint8List _tbs, _serialRaw, _issuerRaw, _subjectRaw, _spki;
  late final Uint8List _sigAlgOid, _signature;
  late final DateTime notBefore, notAfter;

  X509Certificate(Uint8List der) : der = Uint8List.fromList(der) {
    try {
      final top = DerNode.at(this.der, 0).children;
      _tbs = top[0].raw;
      _sigAlgOid = top[1].children[0].body;
      _signature = Uint8List.sublistView(top[2].body, 1);
      final tbs = top[0].children;
      final i = tbs[0].tag == 0xA0 ? 1 : 0;
      _serialRaw = tbs[i].raw;
      _issuerRaw = tbs[i + 2].raw;
      final validity = tbs[i + 3].children;
      notBefore = _time(validity[0]);
      notAfter = _time(validity[1]);
      _subjectRaw = tbs[i + 4].raw;
      _spki = tbs[i + 5].raw;
    } catch (e) {
      throw FormatException('Chứng thư X.509 không đọc được: $e');
    }
  }

  /// Đọc từ PEM (`-----BEGIN CERTIFICATE-----`) hoặc DER.
  factory X509Certificate.parse(List<int> data) {
    final bytes = data is Uint8List ? data : Uint8List.fromList(data);
    if (bytes.isNotEmpty && bytes[0] == 0x30) return X509Certificate(bytes);
    final text = latin1.decode(bytes);
    final m = RegExp(
            r'-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----')
        .firstMatch(text);
    if (m == null) throw const FormatException('Không phải chứng thư PEM/DER');
    return X509Certificate(
        base64.decode(m.group(1)!.replaceAll(RegExp(r'\s'), '')));
  }

  static DateTime _time(DerNode n) {
    final s = latin1.decode(n.body);
    int v(int a, int b) => int.parse(s.substring(a, b));
    if (n.tag == 0x17) {
      final yy = v(0, 2);
      return DateTime.utc(yy < 50 ? 2000 + yy : 1900 + yy, v(2, 4), v(4, 6),
          v(6, 8), v(8, 10), s.length >= 13 ? v(10, 12) : 0);
    }
    return DateTime.utc(
        v(0, 4), v(4, 6), v(6, 8), v(8, 10), v(10, 12), v(12, 14));
  }

  static String? _commonName(Uint8List nameDer) {
    String? cn;
    for (final rdn in DerNode.at(nameDer, 0).children) {
      for (final atv in rdn.children) {
        final kv = atv.children;
        if (!bytesEqual(kv[0].body, const [0x55, 0x04, 0x03])) continue;
        cn = kv[1].tag == 0x1E
            ? String.fromCharCodes([
                for (var k = 0; k + 1 < kv[1].body.length; k += 2)
                  (kv[1].body[k] << 8) | kv[1].body[k + 1]
              ])
            : utf8.decode(kv[1].body, allowMalformed: true);
      }
    }
    return cn;
  }

  /// Phần được ký (TBSCertificate, DER).
  Uint8List get tbsCertificate => _tbs;

  BigInt get serialNumber =>
      Bytes.bytesToBigInt(DerNode.at(_serialRaw, 0).body);

  /// Tên bên cấp / chủ thể ở dạng DER (để so khớp chính xác).
  Uint8List get issuerDer => _issuerRaw;
  Uint8List get subjectDer => _subjectRaw;

  /// INTEGER số sê-ri ở dạng DER (dùng trong IssuerAndSerialNumber của CMS).
  Uint8List get serialDer => _serialRaw;

  String? get subjectCommonName => _commonName(_subjectRaw);
  String? get issuerCommonName => _commonName(_issuerRaw);

  bool get isSelfIssued => bytesEqual(_issuerRaw, _subjectRaw);

  bool isValidAt(DateTime t) => !t.isBefore(notBefore) && !t.isAfter(notAfter);

  /// SubjectPublicKeyInfo (DER).
  Uint8List get spkiDer => _spki;

  /// SHA-256 của [spkiDer] — cùng cách tính với `keyId` của khoá trên thẻ.
  Uint8List get keyId => HashAlgorithm.sha256.hash(_spki);

  /// Khoá ML-DSA trong chứng thư; `null` nếu là khoá loại khác.
  MlDsaPublicKey? get mlDsaPublicKey {
    try {
      return MlDsaPublicKey.fromSpki(_spki);
    } on FormatException {
      return null;
    }
  }

  /// Khoá RSA/EC trong chứng thư; `null` nếu là khoá loại khác.
  CardPublicKey? get classicalPublicKey {
    try {
      return CardPublicKey.fromSpki(_spki);
    } catch (_) {
      return null;
    }
  }

  bool get isMlDsa => mlDsaPublicKey != null;

  /// Thuật toán ký của chứng thư (OID đã mã hoá, không gồm tag và độ dài).
  Uint8List get signatureAlgorithmOid => _sigAlgOid;
  Uint8List get signature => _signature;

  /// Chữ ký của chứng thư này có đúng là do khoá trong [issuer] ký không
  /// (ML-DSA-44/65/87, RSA PKCS#1 v1.5 hoặc ECDSA với SHA-256/384/512).
  /// Chứng thư tự ký: `cert.verifySignature(cert)`.
  bool verifySignature(X509Certificate issuer) {
    try {
      if (!bytesEqual(_issuerRaw, issuer._subjectRaw)) return false;
      final pq = issuer.mlDsaPublicKey;
      if (pq != null) {
        return bytesEqual(_sigAlgOid, mlDsaOid(pq.parameterSet)) &&
            pq.verify(_tbs, _signature);
      }
      final key = issuer.classicalPublicKey;
      for (final h in HashAlgorithm.values) {
        if (key is RsaCardPublicKey &&
            bytesEqual(_sigAlgOid, rsaSignatureOid(h))) {
          return key.verifyDigest(h.hash(_tbs), _signature);
        }
        if (key is EcCardPublicKey &&
            bytesEqual(_sigAlgOid, ecdsaSignatureOid(h))) {
          return key.verifyDigest(h.hash(_tbs),
              EcdsaSignature.derToRaw(_signature, key.curve.fieldBytes));
        }
      }
      return false;
    } catch (_) {
      return false;
    }
  }

  @override
  String toString() => 'X509Certificate(${subjectCommonName ?? '?'}, '
      '${mlDsaPublicKey?.parameterSet.label ?? classicalPublicKey ?? 'khoá lạ'})';
}

/// OID (đã mã hoá) của ML-DSA: `2.16.840.1.101.3.4.3.17/18/19`.
List<int> mlDsaOid(MlDsaParameterSet p) => [
      0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, //
      0x11 + MlDsaParameterSet.values.indexOf(p),
    ];

List<int> hashOid(HashAlgorithm h) =>
    [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, h.index + 1];
List<int> rsaSignatureOid(HashAlgorithm h) =>
    [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B + h.index];
List<int> ecdsaSignatureOid(HashAlgorithm h) =>
    [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 + h.index];
