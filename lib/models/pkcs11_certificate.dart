import 'dart:convert';
import 'dart:typed_data';

import '../src/pdf/cms.dart' show DerElement;
import '../src/public_key.dart';
import 'pkcs11_token_info.dart';

/// Một chứng thư số tìm thấy trên USB token qua thư viện PKCS#11.
///
/// Lấy danh sách bằng `Nfcsigner.pkcs11ListCertificates`, rồi truyền chính
/// đối tượng này vào các hàm ký `...WithPkcs11` để chọn token và khóa.
class Pkcs11Certificate {
  Pkcs11Certificate({
    required this.modulePath,
    required this.slotId,
    required this.tokenLabel,
    required this.tokenSerial,
    this.tokenManufacturer = '',
    this.tokenModel = '',
    this.protectedAuthPath = false,
    this.label = '',
    required this.id,
    required this.certificate,
    Pkcs11TokenInfo? token,
  }) : token = token ??
            Pkcs11TokenInfo(
              slotId: slotId,
              label: tokenLabel,
              serial: tokenSerial,
              manufacturer: tokenManufacturer,
              model: tokenModel,
              protectedAuthPath: protectedAuthPath,
            );

  /// Tạo từ map do lớp native trả về.
  factory Pkcs11Certificate.fromMap(String modulePath, Map<dynamic, dynamic> m) =>
      Pkcs11Certificate(
        modulePath: modulePath,
        slotId: m['slotId'] as int,
        tokenLabel: m['tokenLabel'] as String? ?? '',
        tokenSerial: m['tokenSerial'] as String? ?? '',
        tokenManufacturer: m['tokenManufacturer'] as String? ?? '',
        tokenModel: m['tokenModel'] as String? ?? '',
        protectedAuthPath: m['protectedAuthPath'] as bool? ?? false,
        label: m['label'] as String? ?? '',
        id: m['id'] as Uint8List? ?? Uint8List(0),
        certificate: m['certificate'] as Uint8List,
        token: Pkcs11TokenInfo.fromMap(m),
      );

  /// Đường dẫn thư viện PKCS#11 (.dll) của nhà sản xuất token.
  final String modulePath;

  /// Khe (slot) PKCS#11 chứa token. Có thể đổi khi rút/cắm lại token; khi ký,
  /// token được tìm theo [tokenSerial] trước.
  final int slotId;
  final String tokenLabel;
  final String tokenSerial;
  final String tokenManufacturer;
  final String tokenModel;

  /// Token có bàn phím/hộp thoại nhập PIN riêng: có thể ký với PIN rỗng.
  final bool protectedAuthPath;

  /// Nhãn (CKA_LABEL) của chứng thư trên token.
  final String label;

  /// CKA_ID: dùng để tìm khóa bí mật đi kèm chứng thư.
  final Uint8List id;

  /// Chứng thư X.509 dạng DER.
  final Uint8List certificate;

  /// Thông tin token tại thời điểm liệt kê (kể cả tình trạng PIN). Đọc lại
  /// tình trạng mới nhất bằng `Nfcsigner.pkcs11GetTokenInfo`.
  final Pkcs11TokenInfo token;

  late final PublicKeyInfo? _publicKey = () {
    try {
      return PublicKeyInfo.fromCertificate(certificate);
    } catch (_) {
      return null;
    }
  }();

  /// Khóa công khai trong chứng thư (tương đương `getRsaPublicKey` của nhánh
  /// thẻ). `null` nếu không đọc được chứng thư.
  PublicKeyInfo? get publicKey => _publicKey;

  /// Loại khóa: quyết định cơ chế ký (RSA PKCS#1 v1.5 hoặc ECDSA).
  PublicKeyAlgorithm get keyAlgorithm => _publicKey?.algorithm ?? PublicKeyAlgorithm.unknown;

  late final _X509Summary? _summary = _X509Summary.tryParse(certificate);

  /// Chủ thể, ví dụ `CN=Nguyễn Văn A, O=Công ty X, C=VN`. Rỗng nếu không đọc
  /// được chứng thư.
  String get subject => _summary?.subject ?? '';

  /// Tên người sở hữu (CN của chủ thể), hoặc [label] nếu không có.
  String get subjectCommonName => _summary?.subjectCn ?? label;

  /// Đơn vị cấp (CN của bên cấp).
  String get issuerCommonName => _summary?.issuerCn ?? '';

  /// Số serial của chứng thư (hex, chữ hoa).
  String get serialNumber => _summary?.serial ?? '';

  DateTime? get notBefore => _summary?.notBefore;
  DateTime? get notAfter => _summary?.notAfter;

  /// Chứng thư đang trong thời hạn hiệu lực (không kiểm tra thu hồi).
  bool get isValidNow {
    final now = DateTime.now().toUtc();
    final from = notBefore, to = notAfter;
    return from != null && to != null && !now.isBefore(from) && !now.isAfter(to);
  }

  @override
  String toString() =>
      'Pkcs11Certificate($subjectCommonName, token: $tokenLabel #$tokenSerial, '
      'issuer: $issuerCommonName, notAfter: $notAfter)';
}

class _X509Summary {
  _X509Summary(this.subject, this.subjectCn, this.issuerCn, this.serial,
      this.notBefore, this.notAfter);

  final String subject;
  final String? subjectCn;
  final String? issuerCn;
  final String serial;
  final DateTime? notBefore;
  final DateTime? notAfter;

  static _X509Summary? tryParse(Uint8List der) {
    try {
      final tbs = DerElement.read(der, 0).children().first.children();
      final i = tbs[0].tag == 0xA0 ? 1 : 0;
      // serial, signature, issuer, validity, subject
      final serial = tbs[i].content
          .map((b) => b.toRadixString(16).padLeft(2, '0'))
          .join()
          .replaceFirst(RegExp(r'^(00)+(?=.)'), '')
          .toUpperCase();
      final issuer = _name(tbs[i + 2]);
      final validity = tbs[i + 3].children();
      final subject = _name(tbs[i + 4]);
      return _X509Summary(
        subject.map((e) => '${e.$1}=${e.$2}').join(', '),
        _cn(subject),
        _cn(issuer),
        serial,
        _time(validity[0]),
        _time(validity[1]),
      );
    } catch (_) {
      return null;
    }
  }

  static String? _cn(List<(String, String)> name) {
    for (final e in name) {
      if (e.$1 == 'CN') return e.$2;
    }
    return null;
  }

  static const _oidNames = {
    '550403': 'CN',
    '550405': 'SERIALNUMBER',
    '550406': 'C',
    '550407': 'L',
    '550408': 'ST',
    '55040a': 'O',
    '55040b': 'OU',
    '55040c': 'T',
    '0992268993f22c640101': 'UID',
    '2a864886f70d010901': 'E',
  };

  static List<(String, String)> _name(DerElement name) {
    final out = <(String, String)>[];
    for (final rdn in name.children()) {
      for (final atv in rdn.children()) {
        final parts = atv.children();
        final oidHex =
            parts[0].content.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
        out.add((_oidNames[oidHex] ?? 'OID.$oidHex', _string(parts[1])));
      }
    }
    return out;
  }

  static String _string(DerElement e) {
    final c = e.content;
    switch (e.tag) {
      case 0x0C: // UTF8String
        return utf8.decode(c, allowMalformed: true);
      case 0x1E: // BMPString (UTF-16BE)
        return String.fromCharCodes([
          for (var i = 0; i + 1 < c.length; i += 2) (c[i] << 8) | c[i + 1],
        ]);
      default: // PrintableString, IA5String, T61String...
        return latin1.decode(c);
    }
  }

  static DateTime? _time(DerElement e) {
    var s = latin1.decode(e.content);
    if (!s.endsWith('Z')) return null;
    s = s.substring(0, s.length - 1);
    if (e.tag == 0x17) {
      // UTCTime: YYMMDDHHMM[SS]Z, năm 50-99 là 19xx.
      final yy = int.parse(s.substring(0, 2));
      s = '${yy >= 50 ? 19 : 20}$s';
    }
    if (s.length == 12) s = '${s}00';
    if (s.length < 14) return null;
    int p(int a, int b) => int.parse(s.substring(a, b));
    return DateTime.utc(p(0, 4), p(4, 6), p(6, 8), p(8, 10), p(10, 12), p(12, 14));
  }
}
