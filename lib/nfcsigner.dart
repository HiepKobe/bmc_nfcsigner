import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'models/card_status.dart';
import 'models/service_result.dart'; // Import ServiceResult
import 'models/pdf_signature_config.dart';
import 'models/xml_signature_config.dart';
import 'models/pkcs11_certificate.dart';
import 'models/pkcs11_token_info.dart';
import 'src/xml_signer.dart';
import 'src/public_key.dart';
import 'src/pdf/pdf_document.dart' show PdfFormatException;
import 'src/pdf/pdf_incremental_signer.dart';
import 'src/pdf/signature_appearance.dart';
import 'src/card_prompt.dart';
import 'src/openpgp/apdu.dart';
import 'src/openpgp/card_key.dart' hide EcdsaSignature;
import 'src/openpgp/fingerprint.dart';
import 'src/openpgp/openpgp_card.dart';
import 'src/pdf/pdf_signer.dart';
import 'src/pqc/pqc_card.dart';

// Xuất các model để người dùng plugin có thể truy cập dễ dàng
export 'models/service_result.dart';
export 'models/card_status.dart';
export 'models/pdf_signature_config.dart';
export 'models/xml_signature_config.dart';
export 'models/pkcs11_certificate.dart';
export 'models/pkcs11_token_info.dart';
export 'src/crypto_utils.dart';
export 'src/xml_signer.dart';
export 'src/card_session.dart';
export 'src/card_prompt.dart';
export 'src/card_reader_state.dart';
export 'src/public_key.dart' show PublicKeyInfo, PublicKeyAlgorithm, EcCurve, EcdsaSignature, SignatureVerifier;
export 'src/pdf/pdf_incremental_signer.dart' show PdfPreparedSignature, PdfSignatureMismatchException;

// API OpenPGP (RSA + ECC, ký / wrap / unwrap) và USB token vân tay (S-USB Pro).
// EcdsaSignature lấy từ src/public_key.dart (cùng hàm rawToDer / derToRaw).
export 'src/openpgp/apdu.dart'
    show
        ApduTransport,
        ApduResponse,
        PgpCardException,
        FingerprintFailure,
        FingerprintEnrollStage,
        FingerprintEnrollStop;
export 'src/openpgp/fingerprint.dart';
export 'src/openpgp/card_key.dart' hide EcdsaSignature;
export 'src/openpgp/key_wrap.dart'
    show KeyWrap, KeyWrapAlgorithm, ParsedWrappedKey;
export 'src/openpgp/openpgp_card.dart';
export 'src/openpgp/transport_factory.dart';

// Ký hậu lượng tử ML-DSA (FIPS 204) bằng applet PQC trong firmware S-USB Pro.
export 'src/pqc/mldsa.dart';
export 'src/pqc/pqc_card.dart';

// Ký PDF PAdES: lai RSA/ECC + ML-DSA, thuần ML-DSA (RFC 9882), và kiểm chữ ký.
export 'src/pdf/pdf_document.dart' show PdfFormatException;
export 'src/pdf/pdf_signer.dart';

// Chứng thư X.509 với khoá RSA, EC và ML-DSA (RFC 9881).
export 'src/x509/x509_certificate.dart' show X509Certificate;

part 'src/fingerprint_token.dart';
/// Enum định nghĩa vai trò của khóa trên thẻ.
enum KeyRole {
  /// Khóa dùng để ký (Signature)
  sig,
  /// Khóa dùng để giải mã (Decryption)
  dec,
  /// Khóa dùng để xác thực (Authentication)
  aut,
  /// Khóa dùng cho Secure Messaging
  sm,
}
class Nfcsigner {
  static const MethodChannel _channel = MethodChannel('nfcsigner');

  /// Chỉ dùng cho test: ép [signPdf] đi đường ký PDF bằng Dart (mặc định
  /// dùng trên iOS và macOS).
  @visibleForTesting
  static bool? debugUseDartPdfSigner;

  /// Thực hiện chuỗi lệnh ký số hoàn chỉnh trên thẻ thông minh.
  ///
  /// Bao gồm các bước: Chọn Applet, Xác thực PIN, và Ký dữ liệu.
  /// Trả về một đối tượng [ServiceResult] chứa chữ ký hoặc thông tin lỗi chi tiết.
  static Future<ServiceResult<Uint8List>> generateSignature({
    required String appletID,
    required String pin,
    required Uint8List dataToSign,
    int keyIndex = 0,
  }) async {
    try {
      final Map<String, dynamic> arguments = {
        'appletID': appletID,
        'pin': pin,
        'dataToSign': dataToSign,
        'keyIndex': keyIndex,
      };

      // Gọi phương thức native
      final Uint8List? signature = await _channel.invokeMethod('generateSignature', arguments);

      // Nếu native trả về dữ liệu (không có exception), đó là thành công
      return ServiceResult.success(signature);

    } on PlatformException catch (e) {
      // Nếu native ném ra một exception, chuyển đổi nó thành một ServiceResult thất bại
      return ServiceResult.fromPlatformException(e);
    } on MissingPluginException {
      return ServiceResult.failure(
        status: CardStatus.operationNotSupported,
        message: 'Nền tảng này chưa hỗ trợ thao tác này',
      );
    } catch (e) {
      // Bắt các lỗi không mong muốn khác
      return ServiceResult.failure(
        status: CardStatus.unknownError,
        message: e.toString(),
      );
    }
  }
  /// Ký bằng khóa AUT (Authentication) qua APDU INTERNAL AUTHENTICATE (INS 0x88).
  ///
  /// Khác với [generateSignature] — vốn dùng khóa SIG qua PSO:CDS (INS 0x2A, PIN
  /// mode 0x81) cho ký tài liệu PDF/XML. Hàm này dùng khóa AUT (PKCS#11 id 3,
  /// PIN mode 0x82), là khóa dành cho xác thực client TLS, ví dụ OpenVPN với
  /// `management-external-key`.
  ///
  /// [dataToSign] là DigestInfo thuần — thẻ tự thêm padding PKCS#1 v1.5.
  /// Trả về chữ ký thô: RSA là chuỗi bằng kích thước modulus; ECDSA là `r||s`
  /// (bên gọi tự chuyển sang DER).
  static Future<ServiceResult<Uint8List>> internalAuthenticate({
    required String appletID,
    required String pin,
    required Uint8List dataToSign,
  }) async {
    try {
      final Map<String, dynamic> arguments = {
        'appletID': appletID,
        'pin': pin,
        'dataToSign': dataToSign,
      };

      final Uint8List? signature =
          await _channel.invokeMethod('internalAuthenticate', arguments);

      return ServiceResult.success(signature);

    } on PlatformException catch (e) {
      return ServiceResult.fromPlatformException(e);
    } on MissingPluginException {
      return ServiceResult.failure(
        status: CardStatus.operationNotSupported,
        message: 'Nền tảng này chưa hỗ trợ thao tác này',
      );
    } catch (e) {
      return ServiceResult.failure(
        status: CardStatus.unknownError,
        message: e.toString(),
      );
    }
  }

  /// Thực hiện chuỗi lệnh ký số XML hoàn chỉnh trên thẻ thông minh.
  ///
  /// Bao gồm các bước: Chọn Applet, Xác thực PIN, và Ký dữ liệu.
  /// Trả về một đối tượng [ServiceResult] chứa chữ ký hoặc thông tin lỗi chi tiết.
  ///
  static Future<ServiceResult<Map<String, Uint8List>>> generateXMLSignature({
    required String appletID,
    required String pin,
    required Uint8List dataToSign,
    int keyIndex = 0,
  }) async {
    try {
      if (kDebugMode) {
        print('🔍 [XML Single Session] Bắt đầu ký XML trong một session');
      }

      final Map<String, dynamic> arguments = {
        'appletID': appletID,
        'pin': pin,
        'dataToSign': dataToSign,
        'keyIndex': keyIndex,
      };

      final dynamic result = await _channel.invokeMethod('generateXMLSignature', arguments);

      if (kDebugMode) {
        print('🔍 [XML Single Session] Kiểu kết quả: ${result.runtimeType}');
      }

      Uint8List certificate;
      Uint8List signature;

      if (result is Uint8List) {
        if (kDebugMode) {
          print('🔍 [XML Single Session] Nhận Uint8List từ iOS');
        }
        // iOS trả về Uint8List chứa JSON
        final String jsonString = String.fromCharCodes(result);
        final Map<String, dynamic> resultMap = jsonDecode(jsonString);

        certificate = base64.decode(resultMap['certificate'] as String);
        signature = base64.decode(resultMap['signature'] as String);

      } else if (result is Map) {
        if (kDebugMode) {
          print('🔍 [XML Single Session] Nhận Map từ Android');
        }
        // Android trả về Map trực tiếp
        final Map<dynamic, dynamic> resultMap = result;

        // Xử lý cả hai trường hợp: String (base64) hoặc Uint8List
        if (resultMap['certificate'] is String) {
          certificate = base64.decode(resultMap['certificate'] as String);
        } else {
          throw Exception('Định dạng certificate không hợp lệ từ Android: ${resultMap['certificate']?.runtimeType}');
        }

        if (resultMap['signature'] is String) {
          signature = base64.decode(resultMap['signature'] as String);
        } else {
          throw Exception('Định dạng signature không hợp lệ từ Android: ${resultMap['signature']?.runtimeType}');
        }
      } else {
        throw Exception('Kiểu kết quả không được hỗ trợ: ${result.runtimeType}');
      }

      if (kDebugMode) {
        print('✅ [XML Single Session] Ký XML thành công');
        print(
            '✅ [XML Single Session] Certificate length: ${certificate.length}');
        print('✅ [XML Single Session] Signature length: ${signature.length}');
      }
      return ServiceResult.success({
        'certificate': certificate,
        'signature': signature,
      });

    } on PlatformException catch (e) {
      if (kDebugMode) {
        print('❌ [XML Single Session] PlatformException: ${e.message}');
      }
      return ServiceResult.fromPlatformException(e);
    } on MissingPluginException {
      return ServiceResult.failure(
        status: CardStatus.operationNotSupported,
        message: 'Nền tảng này chưa hỗ trợ thao tác này',
      );
    } catch (e, stackTrace) {
      if (kDebugMode) {
        print('❌ [XML Single Session] Lỗi không mong muốn: $e');
        print('❌ [XML Single Session] Stack trace: $stackTrace');
      }
      return ServiceResult.failure(
        status: CardStatus.unknownError,
        message: 'Lỗi ký XML: $e',
      );
    }
  }

  /// Lấy khóa công khai RSA từ thẻ dựa trên vai trò của khóa.

  static Future<ServiceResult<Uint8List>> getRsaPublicKey({
    required String appletID,
    required KeyRole keyRole,
  }) async {
    try {
      // Chuyển enum thành chuỗi mà lớp native mong đợi
      final String keyRoleString = keyRole.toString().split('.').last;

      final Map<String, dynamic> arguments = {
        'appletID': appletID,
        'keyRole': keyRoleString,
      };

      final Uint8List? publicKey = await _channel.invokeMethod('getRsaPublicKey', arguments);

      return ServiceResult.success(publicKey);

    } on PlatformException catch (e) {
      return ServiceResult.fromPlatformException(e);
    } on MissingPluginException {
      return ServiceResult.failure(
        status: CardStatus.operationNotSupported,
        message: 'Nền tảng này chưa hỗ trợ thao tác này',
      );
    } catch (e) {
      return ServiceResult.failure(
        status: CardStatus.unknownError,
        message: e.toString(),
      );
    }
  }
  /// Theo chuẩn BMC Card, đối tượng Certificate được lưu với tag `7F21`.
  static Future<ServiceResult<Uint8List>> getCertificate({
    required String appletID,
    required KeyRole keyRole,
  }) async {
    try {
      final String keyRoleString = keyRole.toString().split('.').last;

      final Map<String, dynamic> arguments = {
        'appletID': appletID,
        'keyRole': keyRoleString,
      };

      final Uint8List? certificate = await _channel.invokeMethod('getCertificate', arguments);

      return ServiceResult.success(certificate);

    } on PlatformException catch (e) {
      return ServiceResult.fromPlatformException(e);
    } on MissingPluginException {
      return ServiceResult.failure(
        status: CardStatus.operationNotSupported,
        message: 'Nền tảng này chưa hỗ trợ thao tác này',
      );
    } catch (e) {
      return ServiceResult.failure(
        status: CardStatus.unknownError,
        message: e.toString(),
      );
    }
  }

  /// Ký trực tiếp lên một file PDF bằng cách sử dụng logic native.
  ///
  /// [pdfBytes] là nội dung (dạng byte) của file PDF gốc.
  ///
  /// [pdfHashBytes] không còn được dùng: dữ liệu thẻ cần ký là hash của
  /// *signed attributes* trong CMS, chỉ tính được trong lúc dựng chữ ký, nên
  /// lớp native tự tính. Tham số được giữ lại để không phá vỡ mã cũ.
  ///
  /// Trả về một ServiceResult chứa nội dung (dạng byte) của file PDF đã được ký.
  /// Nền tảng không tạo được chữ ký PDF thật sẽ trả lỗi
  /// [CardStatus.operationNotSupported], không bao giờ trả lại PDF chưa ký.
  static Future<ServiceResult<Uint8List>> signPdf({
    required Uint8List pdfBytes,
    required String appletID,
    required String pin,
    int keyIndex = 0,
    String reason = "Ký duyệt!",
    String location = "Hanoi",
    PdfSignatureConfig? signatureConfig,
    @Deprecated('Không còn được dùng; lớp native tự tính dữ liệu cần ký')
    Uint8List? pdfHashBytes,
  }) async {
    if (debugUseDartPdfSigner ?? (!kIsWeb && (Platform.isIOS || Platform.isMacOS))) {
      return _signPdfInDart(
        pdfBytes: pdfBytes,
        appletID: appletID,
        pin: pin,
        keyIndex: keyIndex,
        reason: reason,
        location: location,
        config: signatureConfig ?? const PdfSignatureConfig(),
      );
    }
    try {
      final Map<String, dynamic> arguments = {
        'pdfBytes': pdfBytes,
        'appletID': appletID,
        'pin': pin,
        'keyIndex': keyIndex,
        'reason': reason,
        'location': location,
        'signatureConfig': await _nativeSignatureConfig(signatureConfig),
        // Giữ khoá này cho lớp native cũ; lớp native mới bỏ qua nó.
        // ignore: deprecated_member_use_from_same_package
        'pdfHashBytes': pdfHashBytes ?? Uint8List(0),
      };

      final dynamic result = await _channel.invokeMethod('signPdf', arguments);

      if (result is Uint8List && result.isNotEmpty) {
        return ServiceResult.success(result);
      } else if (result is Map) {
        // Bản native build thiếu thư viện PDF (PoDoFo) chỉ trả dữ liệu thô.
        // Không được coi PDF gốc là "đã ký".
        return ServiceResult.failure(
          status: CardStatus.operationNotSupported,
          message: 'Nền tảng này được build không kèm thư viện ký PDF',
        );
      } else {
        return ServiceResult.failure(
          status: CardStatus.unknownError,
          message: 'Định dạng kết quả không hợp lệ từ nền tảng',
        );
      }

    } on PlatformException catch (e) {
      return ServiceResult.fromPlatformException(e);
    } on MissingPluginException {
      return ServiceResult.failure(
        status: CardStatus.operationNotSupported,
        message: 'Nền tảng này chưa hỗ trợ thao tác này',
      );
    } catch (e) {
      return ServiceResult.failure(
        status: CardStatus.unknownError,
        message: e.toString(),
      );
    }
  }
  /// Ký số một tài liệu XML theo chuẩn XML-DSig (hoàn toàn trên Dart)
  ///
  /// [xmlContent] là nội dung XML cần ký
  /// [appletID] là ID của applet trên thẻ
  /// [pin] là mã PIN để xác thực
  /// [keyIndex] là chỉ số của khóa ký (mặc định 0)
  /// [signatureConfig] là cấu hình cho chữ ký XML
  /// Trả về một ServiceResult chứa nội dung XML đã được ký
  static Future<ServiceResult<String>> signXml({
    required String xmlContent,
    required String appletID,
    required String pin,
    int keyIndex = 0,
    XmlSignatureConfig? signatureConfig,
  }) async {
    try {

      // Tạo DigestInfo cho XML
      final digestInfo = XmlSigner.createDigestInfoForXml(
        xmlContent: xmlContent,
        config: signatureConfig ?? const XmlSignatureConfig(),
      );
      // Platform-specific implementation
      ServiceResult<Map<String, Uint8List>> resultData;
      if (Platform.isIOS || Platform.isAndroid) {
        // Ký DigestInfo bằng thẻ
        resultData = await generateXMLSignature(
          appletID: appletID,
          pin: pin,
          dataToSign: digestInfo,
          keyIndex: keyIndex,
        );

        if (!resultData.isSuccess) {
          return ServiceResult.failure(
            status: resultData.status,
            message: 'Lỗi ký số: ${resultData.message}',
          );
        }
      }
      else {
        if (kDebugMode) {
          print('🔍 [XML Signing] Desktop: lấy certificate và ký trong hai giao dịch');
        }
        // Sử dụng multiple sessions approach cho Android
        final certificateResult = await getCertificate(
          appletID: appletID,
          keyRole: KeyRole.sig,
        );

        if (!certificateResult.isSuccess) {
          return ServiceResult.failure(
            status: certificateResult.status,
            message: 'Lỗi lấy certificate: ${certificateResult.message}',
          );
        }

        final signatureResult = await generateSignature(
          appletID: appletID,
          pin: pin,
          dataToSign: digestInfo,
          keyIndex: keyIndex,
        );

        if (!signatureResult.isSuccess) {
          return ServiceResult.failure(
            status: signatureResult.status,
            message: 'Lỗi ký số: ${signatureResult.message}',
          );
        }
        if (certificateResult.data == null || signatureResult.data == null) {
          return ServiceResult.failure(
            status: CardStatus.unknownError,
            message: 'Thẻ không trả về certificate hoặc chữ ký',
          );
        }
        resultData = ServiceResult.success({
          'certificate': certificateResult.data!,
          'signature': signatureResult.data!,
        });
      }
      // Tạo XML đã ký
      final signedXml = XmlSigner.signXml(
        xmlContent: xmlContent,
        signatureBytes: resultData.data!['signature']!,
        certificateBytes: resultData.data!['certificate']!,
        config: signatureConfig ?? const XmlSignatureConfig(),
      );

      return ServiceResult.success(signedXml);

    } on MissingPluginException {
      return ServiceResult.failure(
        status: CardStatus.operationNotSupported,
        message: 'Nền tảng này chưa hỗ trợ thao tác này',
      );
    } catch (e) {
      return ServiceResult.failure(
        status: CardStatus.unknownError,
        message: 'Lỗi ký XML: $e',
      );
    }
  }

  /// Ký PDF với phần xử lý PDF chạy trên Dart (cập nhật tăng dần + CMS), khoá
  /// nằm trên thẻ.
  ///
  /// Dùng trên iOS và macOS, nơi không có thư viện ký PDF native. Thẻ chỉ ký
  /// một DigestInfo. Trên iOS, chữ ký và certificate lấy trong cùng một lần
  /// chạm thẻ (lệnh native `generateXMLSignature`, vốn là "ký + đọc
  /// certificate"); macOS (đầu đọc cắm sẵn) dùng hai lệnh riêng.
  static Future<ServiceResult<Uint8List>> _signPdfInDart({
    required Uint8List pdfBytes,
    required String appletID,
    required String pin,
    required int keyIndex,
    required String reason,
    required String location,
    required PdfSignatureConfig config,
  }) {
    return _signPdfWith(
      pdfBytes: pdfBytes,
      reason: reason,
      location: location,
      config: config,
      sign: (digestInfo) async {
        if (!kIsWeb && Platform.isMacOS && debugUseDartPdfSigner == null) {
          final cert = await getCertificate(appletID: appletID, keyRole: KeyRole.sig);
          if (!cert.isSuccess || cert.data == null) return _failAs(cert);
          final sig = await generateSignature(
              appletID: appletID, pin: pin, dataToSign: digestInfo, keyIndex: keyIndex);
          if (!sig.isSuccess || sig.data == null) return _failAs(sig);
          return ServiceResult.success((signature: sig.data!, certificate: cert.data!));
        }
        final r = await generateXMLSignature(
          appletID: appletID,
          pin: pin,
          dataToSign: digestInfo,
          keyIndex: keyIndex,
        );
        if (!r.isSuccess || r.data == null) return _failAs(r);
        return ServiceResult.success(
            (signature: r.data!['signature']!, certificate: r.data!['certificate']!));
      },
    );
  }

  /// Ký PDF bằng chữ ký lấy từ dịch vụ bên ngoài (ví dụ SIM-PKI qua MSSP),
  /// bước 1: thêm trường chữ ký vào PDF và tính dữ liệu cần ký.
  ///
  /// Gửi `prepared.dataToBeSigned` (DigestInfo SHA-256, DER) làm
  /// `DataToBeSigned` của yêu cầu ký (MSSP: MSS_Format PKCS1), rồi gọi
  /// [completePdfSignature] với chữ ký và certificate nhận được.
  /// `prepared` lưu được bằng `toJson()` / `PdfPreparedSignature.fromJson`.
  static Future<ServiceResult<PdfPreparedSignature>> preparePdfSignature({
    required Uint8List pdfBytes,
    String reason = 'Ký duyệt!',
    String location = '',
    PdfSignatureConfig? signatureConfig,
  }) =>
      _pdfGuard(() async {
        final config = signatureConfig ?? const PdfSignatureConfig();
        final signDate = config.signDate ?? DateTime.now();
        return PdfIncrementalSigner.prepare(
          pdf: pdfBytes,
          signingTime: signDate,
          field: await _signatureField(config, reason, location, signDate),
        );
      });

  /// Bước 2: ghép chữ ký vào PDF đã chuẩn bị bởi [preparePdfSignature].
  ///
  /// - [signature]: chữ ký RSA PKCS#1 v1.5 trên `prepared.dataToBeSigned`
  ///   (MSSP: `MSS_Signature/Base64Signature`). Nhận byte thô hoặc chuỗi
  ///   base64 dạng byte.
  /// - [certificate]: certificate của người ký (MSSP: `MSS_Registration` →
  ///   `X509Certificate`). Nhận DER, base64 (kể cả base64 hai lần như
  ///   `vgca.mssp.jar` trả về) hoặc PEM.
  ///
  /// Chữ ký được kiểm tra bằng khoá công khai trong certificate trước khi ghi.
  static ServiceResult<Uint8List> completePdfSignature({
    required PdfPreparedSignature prepared,
    required Uint8List signature,
    required Uint8List certificate,
  }) {
    try {
      final cert = _decodeDer(certificate, 'Certificate');
      return ServiceResult.success(PdfIncrementalSigner.complete(
        prepared: prepared,
        signature: _decodeSignature(signature, cert),
        certificate: cert,
      ));
    } catch (e) {
      return _pdfError(e);
    }
  }

  /// Certificate: DER, hoặc base64 / PEM (có thể lồng nhau tối đa 2 lớp).
  static Uint8List _decodeDer(Uint8List data, String what) {
    var bytes = data;
    for (var i = 0; i < 3 && !(bytes.isNotEmpty && bytes[0] == 0x30); i++) {
      final text = latin1
          .decode(bytes, allowInvalid: true)
          .replaceAll(RegExp(r'-----[A-Z ]+-----'), '')
          .replaceAll(RegExp(r'\s'), '');
      try {
        bytes = base64.decode(text);
      } on FormatException {
        break;
      }
    }
    if (bytes.isEmpty || bytes[0] != 0x30) {
      throw ArgumentError('$what không đọc được (cần DER, base64 hoặc PEM)');
    }
    return bytes;
  }

  /// Chữ ký: byte thô (RSA: dài bằng modulus; ECDSA: r||s hoặc DER); nếu
  /// không, thử giải base64.
  static Uint8List _decodeSignature(Uint8List data, Uint8List cert) {
    final key = PublicKeyInfo.fromCertificate(cert);
    final bool Function(Uint8List) looksRaw;
    final String expected;
    switch (key.algorithm) {
      case PublicKeyAlgorithm.rsa:
        final len = (key.rsaModulus!.bitLength + 7) ~/ 8;
        looksRaw = (b) => b.length == len;
        expected = 'khoá RSA cần $len byte';
      case PublicKeyAlgorithm.ec:
        final curve = key.ecCurve;
        if (curve == null) throw ArgumentError('Đường cong EC của certificate chưa được hỗ trợ');
        looksRaw = (b) {
          try {
            EcdsaSignature.normalizeToDer(b, curve);
            return true;
          } on FormatException {
            return false;
          }
        };
        expected = 'ECDSA ${curve.name} cần r||s ${2 * curve.byteLength} byte hoặc DER';
      case PublicKeyAlgorithm.unknown:
        throw ArgumentError('Certificate dùng loại khoá chưa được hỗ trợ');
    }
    if (looksRaw(data)) return data;
    try {
      final text = latin1.decode(data).replaceAll(RegExp(r'\s'), '');
      final decoded = base64.decode(text);
      if (looksRaw(decoded)) return decoded;
    } on FormatException {
      // rơi xuống lỗi bên dưới
    }
    throw ArgumentError('Chữ ký dài ${data.length} byte, $expected');
  }

  static ServiceResult<T> _failAs<T>(ServiceResult<Object?> r) => ServiceResult.failure(
      status: r.status,
      message: r.message,
      sw1: r.sw1,
      sw2: r.sw2,
      fingerprintFailure: r.fingerprintFailure,
      retriesLeft: r.retriesLeft,
      enrollStop: r.enrollStop);

  /// Cấu hình gửi xuống lớp native (Android: iText, Windows: PoDoFo): ảnh chữ
  /// ký đã cắt viền trong suốt / trắng và cờ "Chỉ hình ảnh" đã xác định, để
  /// mọi nền tảng căn ảnh và chữ giống bộ vẽ Dart.
  static Future<Map<String, dynamic>?> _nativeSignatureConfig(PdfSignatureConfig? config) async {
    if (config == null) return null;
    final map = config.toMap();
    final image = config.signatureImage;
    if (image != null && image.isNotEmpty) {
      map['signatureImage'] = await SignatureAppearanceRenderer.trimToInk(image);
    }
    map['imageOnly'] = config.isImageOnly;
    return map;
  }

  static Future<PdfSignatureField> _signatureField(
      PdfSignatureConfig config, String reason, String location, DateTime signDate) async {
    // Cùng kiểu hiển thị với ký HSM: tên, "Ngày:", "Email:", "Location:".
    final appearance = await SignatureAppearanceRenderer.renderConfig(config,
        signDate: signDate, location: location);
    return PdfSignatureField(
      pageNumber: config.pageNumber,
      x: config.x,
      y: config.y,
      width: config.width,
      height: config.height,
      signerName: config.signerName,
      reason: reason,
      location: location,
      contactInfo: config.contact,
      appearance: appearance,
    );
  }

  static Future<ServiceResult<T>> _pdfGuard<T>(Future<T> Function() body) async {
    try {
      return ServiceResult.success(await body());
    } catch (e) {
      return _pdfError(e);
    }
  }

  static ServiceResult<T> _pdfError<T>(Object e) => switch (e) {
        PdfSignatureMismatchException() =>
          ServiceResult.failure(status: CardStatus.unknownError, message: e.toString()),
        PdfFormatException() => ServiceResult.failure(
            status: CardStatus.invalidParameters, message: 'PDF không hợp lệ: ${e.message}'),
        ArgumentError() => ServiceResult.failure(
            status: CardStatus.invalidParameters, message: '${e.message}'),
        _ => ServiceResult.failure(status: CardStatus.unknownError, message: 'Lỗi ký PDF: $e'),
      };

  static Future<ServiceResult<Uint8List>> _signPdfWith({
    required Uint8List pdfBytes,
    required String reason,
    required String location,
    required PdfSignatureConfig config,
    required Future<ServiceResult<({Uint8List signature, Uint8List certificate})>>
            Function(Uint8List digestInfo)
        sign,
  }) async {
    ServiceResult<Object?>? signFailure;
    try {
      final signDate = config.signDate ?? DateTime.now();
      final signed = await PdfIncrementalSigner.sign(
        pdf: pdfBytes,
        signingTime: signDate,
        field: await _signatureField(config, reason, location, signDate),
        signer: (digestInfo) async {
          final r = await sign(digestInfo);
          if (!r.isSuccess || r.data == null) {
            signFailure = r;
            throw const _CardSigningFailed();
          }
          return r.data!;
        },
      );
      return ServiceResult.success(signed);
    } on _CardSigningFailed {
      return _failAs(signFailure!);
    } catch (e) {
      return _pdfError(e);
    }
  }

  /// Giải mã dữ liệu bằng private key trên thẻ thông minh.
  ///
  /// Dùng PSO:DECIPHER (INS 0x2A, P1P2 8086) với command chaining cho
  /// RSA-2048/4096. Mỗi lệnh là một giao dịch thẻ đầy đủ
  /// (connect → SELECT → VERIFY PIN → thao tác → disconnect); để giải mã
  /// nhiều khối trong một lần chạm thẻ, dùng [CardSessionApi.open] thay vì
  /// gọi hàm này lặp lại.
  ///
  /// [appletID] là ID của applet trên thẻ
  /// [pin] là mã PIN để xác thực
  /// [encryptedData] là dữ liệu đã mã hoá cần giải mã
  /// [keyIndex] là chỉ số của khóa giải mã (mặc định 0)
  static Future<ServiceResult<Uint8List>> decryptData({
    required String appletID,
    required String pin,
    required Uint8List encryptedData,
    int keyIndex = 0,
  }) async {
    try {
      final Map<String, dynamic> arguments = {
        'appletID': appletID,
        'pin': pin,
        'encryptedData': encryptedData,
        'keyIndex': keyIndex,
      };

      final Uint8List? result =
          await _channel.invokeMethod('decryptData', arguments);

      // Truoc day tra ve success(null) khi lop native khong co du lieu, nen
      // loi im lang bi bao la thanh cong. Khong con nua.
      if (result == null || result.isEmpty) {
        return ServiceResult.failure(
          status: CardStatus.unknownError,
          message: 'Thẻ không trả về dữ liệu giải mã',
        );
      }
      return ServiceResult.success(result);
    } on PlatformException catch (e) {
      return ServiceResult.fromPlatformException(e);
    } on MissingPluginException {
      return ServiceResult.failure(
        status: CardStatus.operationNotSupported,
        message: 'Nền tảng này chưa hỗ trợ thao tác này',
      );
    } catch (e) {
      return ServiceResult.failure(
        status: CardStatus.unknownError,
        message: 'Lỗi giải mã: $e',
      );
    }
  }

  // ---------------------------------------------------------------------------
  // USB token qua thư viện PKCS#11 của nhà sản xuất (hiện có trên Windows).
  // Khác các hàm ở trên (gửi APDU tới applet trên thẻ), các hàm này dùng được
  // với mọi token có driver PKCS#11: VNPT-CA, Viettel-CA, FPT-CA...
  // Loại khóa (RSA/EC) lấy từ chứng thư; cơ chế ký được chọn tự động.
  // ---------------------------------------------------------------------------

  /// Liệt kê các chứng thư số trên mọi USB token đang cắm. Không cần PIN.
  ///
  /// [modulePath] là đường dẫn file .dll PKCS#11 do nhà sản xuất token cài
  /// kèm driver (phải cùng kiến trúc 64-bit với ứng dụng).
  static Future<ServiceResult<List<Pkcs11Certificate>>> pkcs11ListCertificates({
    required String modulePath,
  }) =>
      _pkcs11Guard(() async {
        final List<dynamic>? list = await _channel.invokeMethod(
            'pkcs11ListCertificates', {'modulePath': modulePath});
        return [
          for (final m in list ?? const [])
            Pkcs11Certificate.fromMap(modulePath, m as Map),
        ];
      });

  /// Đọc thông tin mới nhất của token chứa [certificate], gồm tình trạng PIN
  /// ([Pkcs11TokenInfo.pinStatus]). Không cần PIN; nên gọi trước khi hỏi PIN
  /// để cảnh báo token sắp bị khóa.
  static Future<ServiceResult<Pkcs11TokenInfo>> pkcs11GetTokenInfo({
    required Pkcs11Certificate certificate,
  }) =>
      _pkcs11Guard(() async {
        final Map<dynamic, dynamic>? m =
            await _channel.invokeMethod('pkcs11GetTokenInfo', _pkcs11TokenArgs(certificate));
        if (m == null) {
          throw PlatformException(code: 'UNKNOWN_ERROR', message: 'Không đọc được thông tin token');
        }
        return Pkcs11TokenInfo.fromMap(m);
      });

  /// Ký [dataToSign] bằng khóa đi kèm [certificate] (đăng nhập → ký → đăng xuất).
  ///
  /// [dataToSign] là DigestInfo (DER), ví dụ từ [CryptoUtils.createSha256DigestInfo]
  /// — giống [generateSignature]. Khóa RSA: chữ ký PKCS#1 v1.5 (token tự thêm
  /// padding). Khóa EC: token ký hash nằm trong DigestInfo (CKM_ECDSA), chữ ký
  /// trả về dạng `r || s`.
  ///
  /// [pin] rỗng chỉ dùng cho token có bàn phím/hộp thoại PIN riêng
  /// ([Pkcs11TokenInfo.protectedAuthPath]).
  static Future<ServiceResult<({Uint8List signature, Uint8List certificate})>> pkcs11Sign({
    required Pkcs11Certificate certificate,
    required String pin,
    required Uint8List dataToSign,
  }) =>
      _pkcs11Guard(() => _pkcs11SignWith(
            certificate,
            dataToSign,
            (args) => _channel.invokeMethod('pkcs11Sign', {
              ..._pkcs11TokenArgs(certificate),
              'pin': pin,
              ...args,
            }),
          ));

  /// Giải mã [encryptedData] bằng khóa RSA đi kèm [certificate]
  /// (RSA PKCS#1 v1.5, cơ chế CKM_RSA_PKCS) — tương đương [decryptData].
  static Future<ServiceResult<Uint8List>> pkcs11Decrypt({
    required Pkcs11Certificate certificate,
    required String pin,
    required Uint8List encryptedData,
  }) =>
      _pkcs11Guard(() async => _nonEmpty(
            await _channel.invokeMethod('pkcs11Decrypt', {
              ..._pkcs11TokenArgs(certificate),
              'pin': pin,
              'keyId': certificate.id,
              'mechanism': 'RSA_PKCS',
              'encryptedData': encryptedData,
            }),
            'Token không trả về dữ liệu giải mã',
          ));

  /// Mở phiên: đăng nhập token chứa [certificate] một lần để ký/giải mã
  /// nhiều lần mà không phải nhập lại PIN. Luôn gọi [Pkcs11Session.close]
  /// khi xong (hoặc dùng [pkcs11RunInSession]).
  ///
  /// Mỗi token chỉ có một phiên mở; trong lúc đó các hàm một lần
  /// ([pkcs11Sign], [signPdfWithPkcs11]...) trên token này bị từ chối.
  ///
  /// Phiên tự đóng sau [idleTimeout] không dùng (giống [CardSessionApi.open]);
  /// `null` để tắt.
  static Future<ServiceResult<Pkcs11Session>> pkcs11OpenSession({
    required Pkcs11Certificate certificate,
    required String pin,
    Duration? idleTimeout = const Duration(minutes: 5),
  }) =>
      _pkcs11Guard(() async {
        final int id = await _channel.invokeMethod('pkcs11OpenSession', {
          ..._pkcs11TokenArgs(certificate),
          'pin': pin,
        });
        return Pkcs11Session._(id, certificate, idleTimeout);
      });

  /// Mở phiên, chạy [body], rồi luôn đóng phiên (kể cả khi [body] ném lỗi).
  ///
  /// Trả về lỗi mở phiên (ví dụ sai PIN), hoặc kết quả của [body].
  static Future<ServiceResult<T>> pkcs11RunInSession<T>({
    required Pkcs11Certificate certificate,
    required String pin,
    required Future<T> Function(Pkcs11Session session) body,
  }) async {
    final opened = await pkcs11OpenSession(certificate: certificate, pin: pin);
    if (!opened.isSuccess || opened.data == null) return _failAs(opened);
    final session = opened.data!;
    try {
      return ServiceResult.success(await body(session));
    } catch (e) {
      return ServiceResult.failure(status: CardStatus.unknownError, message: e.toString());
    } finally {
      await session.close();
    }
  }

  /// Ký PDF bằng USB token qua PKCS#11 (một lần đăng nhập). Phần PDF chạy
  /// trên Dart như [signPdf] trên iOS/macOS; hỗ trợ khóa RSA và EC (P-256,
  /// P-384).
  static Future<ServiceResult<Uint8List>> signPdfWithPkcs11({
    required Uint8List pdfBytes,
    required Pkcs11Certificate certificate,
    required String pin,
    String reason = 'Ký duyệt!',
    String location = '',
    PdfSignatureConfig? signatureConfig,
  }) =>
      _signPdfWith(
        pdfBytes: pdfBytes,
        reason: reason,
        location: location,
        config: signatureConfig ?? const PdfSignatureConfig(),
        sign: (digestInfo) =>
            pkcs11Sign(certificate: certificate, pin: pin, dataToSign: digestInfo),
      );

  /// Ký XML (XML-DSig) bằng USB token qua PKCS#11. Khóa EC tự dùng
  /// SignatureMethod `ecdsa-sha256`.
  static Future<ServiceResult<String>> signXmlWithPkcs11({
    required String xmlContent,
    required Pkcs11Certificate certificate,
    required String pin,
    XmlSignatureConfig? signatureConfig,
  }) =>
      _signXmlWithPkcs11(
        xmlContent,
        certificate,
        signatureConfig,
        (digestInfo) => pkcs11Sign(certificate: certificate, pin: pin, dataToSign: digestInfo),
      );

  static Map<String, Object?> _pkcs11TokenArgs(Pkcs11Certificate c) => {
        'modulePath': c.modulePath,
        'tokenSerial': c.tokenSerial,
        'slotId': c.slotId,
      };

  static Uint8List _nonEmpty(Uint8List? data, String message) {
    if (data == null || data.isEmpty) {
      throw PlatformException(code: 'UNKNOWN_ERROR', message: message);
    }
    return data;
  }

  /// Chọn cơ chế theo loại khóa, gọi [invoke] với keyId/mechanism/dataToSign
  /// và đọc kết quả.
  static Future<({Uint8List signature, Uint8List certificate})> _pkcs11SignWith(
    Pkcs11Certificate certificate,
    Uint8List digestInfo,
    Future<dynamic> Function(Map<String, Object?> args) invoke,
  ) async {
    final Map<String, Object?> args;
    switch (certificate.keyAlgorithm) {
      case PublicKeyAlgorithm.rsa:
        args = {'mechanism': 'RSA_PKCS', 'dataToSign': digestInfo};
      case PublicKeyAlgorithm.ec:
        final Uint8List hash;
        try {
          hash = SignatureVerifier.hashFromDigestInfo(digestInfo);
        } on FormatException catch (e) {
          throw PlatformException(code: 'INVALID_PARAMETERS', message: e.message);
        }
        args = {'mechanism': 'ECDSA', 'dataToSign': hash};
      case PublicKeyAlgorithm.unknown:
        throw PlatformException(
            code: 'OPERATION_NOT_SUPPORTED', message: 'Chứng thư dùng loại khóa chưa được hỗ trợ');
    }
    final Map<dynamic, dynamic>? r = await invoke({'keyId': certificate.id, ...args});
    final signature = _nonEmpty(r?['signature'] as Uint8List?, 'Token không trả về chữ ký');
    final fromToken = r?['certificate'] as Uint8List?;
    return (
      signature: signature,
      certificate:
          fromToken != null && fromToken.isNotEmpty ? fromToken : certificate.certificate,
    );
  }

  static Future<ServiceResult<String>> _signXmlWithPkcs11(
    String xmlContent,
    Pkcs11Certificate certificate,
    XmlSignatureConfig? signatureConfig,
    Future<ServiceResult<({Uint8List signature, Uint8List certificate})>> Function(
            Uint8List digestInfo)
        sign,
  ) =>
      _signXmlWith(xmlContent, certificate.keyAlgorithm, signatureConfig, sign);

  /// Ký XML với khoá loại [keyAlgorithm]; [sign] ký DigestInfo và trả chữ ký
  /// (RSA, hoặc ECDSA r||s) kèm chứng thư.
  static Future<ServiceResult<String>> _signXmlWith(
    String xmlContent,
    PublicKeyAlgorithm keyAlgorithm,
    XmlSignatureConfig? signatureConfig,
    Future<ServiceResult<({Uint8List signature, Uint8List certificate})>> Function(
            Uint8List digestInfo)
        sign,
  ) async {
    try {
      var config = signatureConfig ?? const XmlSignatureConfig();
      if (keyAlgorithm == PublicKeyAlgorithm.ec &&
          config.signatureMethod == XmlSigner.rsaSha256) {
        config = XmlSignatureConfig.fromMap({
          ...config.toMap(),
          'signatureMethod': XmlSigner.ecdsaSha256,
        });
      }
      final signed = await sign(
          XmlSigner.createDigestInfoForXml(xmlContent: xmlContent, config: config));
      if (!signed.isSuccess || signed.data == null) return _failAs(signed);
      return ServiceResult.success(XmlSigner.signXml(
        xmlContent: xmlContent,
        signatureBytes: signed.data!.signature,
        certificateBytes: signed.data!.certificate,
        config: config,
      ));
    } catch (e) {
      return ServiceResult.failure(status: CardStatus.unknownError, message: 'Lỗi ký XML: $e');
    }
  }

  // ─── USB token vân tay (S-USB Pro) ──────────────────────────────
  //
  // Các hàm dưới mở kết nối tới applet vân tay, làm một việc rồi đóng. Cần
  // nhiều thao tác trong một kết nối (quản lý vân tay, ký nhiều tài liệu) thì
  // dùng FingerprintToken.open / FingerprintToken.run.

  /// Đọc trạng thái vân tay của USB token (không cần PIN): chế độ, đã đăng
  /// ký chưa, số lần thử, đã ghép cặp với S-USB chưa.
  static Future<ServiceResult<FingerprintStatus>> getFingerprintStatus({
    String? readerHint,
  }) =>
      FingerprintToken.run((t) async => ServiceResult.success(t.status),
          task: CardTask.readKey, readerHint: readerHint);

  /// Ký DigestInfo bằng vân tay trên USB token. Xem [FingerprintToken.sign].
  static Future<ServiceResult<({Uint8List signature, Uint8List certificate})>>
      fingerprintSign({
    required Uint8List dataToSign,
    FingerprintPromptCallback? onFingerprint,
    String? pin,
    String? readerHint,
  }) =>
          FingerprintToken.run((t) => t.sign(dataToSign, pin: pin),
              onFingerprint: onFingerprint, task: CardTask.sign, readerHint: readerHint);

  /// Ký PDF bằng vân tay trên USB token (S-USB Pro). Tham số giống
  /// [signPdfWithPkcs11]; [onFingerprint] nhận lời nhắc chạm cảm biến; [pin]
  /// ký bằng PIN thay cho vân tay (khi vân tay bị khoá / không có cảm biến).
  static Future<ServiceResult<Uint8List>> signPdfWithFingerprint({
    required Uint8List pdfBytes,
    String reason = 'Ký duyệt!',
    String location = '',
    PdfSignatureConfig? signatureConfig,
    FingerprintPromptCallback? onFingerprint,
    String? pin,
    String? readerHint,
  }) =>
      FingerprintToken.run(
        (t) => t.signPdf(
          pdfBytes: pdfBytes,
          reason: reason,
          location: location,
          signatureConfig: signatureConfig,
          pin: pin,
        ),
        onFingerprint: onFingerprint,
        task: CardTask.signPdf,
        readerHint: readerHint,
      );

  /// Ký XML (XML-DSig) bằng vân tay trên USB token (S-USB Pro).
  static Future<ServiceResult<String>> signXmlWithFingerprint({
    required String xmlContent,
    XmlSignatureConfig? signatureConfig,
    FingerprintPromptCallback? onFingerprint,
    String? pin,
    String? readerHint,
  }) =>
      FingerprintToken.run(
        (t) => t.signXml(xmlContent: xmlContent, signatureConfig: signatureConfig, pin: pin),
        onFingerprint: onFingerprint,
        task: CardTask.signXml,
        readerHint: readerHint,
      );

  // ─── Ký hậu lượng tử ML-DSA (S-USB Pro) ─────────────────────────
  //
  // Khoá ML-DSA nằm trong firmware S-USB Pro (applet PQC), tách khỏi khoá và
  // PIN / vân tay của applet OpenPGP. Cần nhiều thao tác hơn (ký dữ liệu bất
  // kỳ, đổi PIN, đăng ký ngón, nạp chứng thư) thì dùng PqcCard.

  /// Đọc trạng thái applet ML-DSA (không cần PIN): đã có khoá chưa, chế độ
  /// mở khoá, đã đăng ký ngón chưa, số lần thử còn lại.
  static Future<ServiceResult<PqcStatus>> getMlDsaStatus({String? readerHint}) =>
      _pqcGuard(() async {
        final card = await PqcCard.connect(task: CardTask.readKey, readerHint: readerHint);
        try {
          return await card.readStatus();
        } finally {
          await card.close();
        }
      });

  /// Ký PDF **lai** bằng S-USB Pro: chữ ký RSA/ECC của thẻ (trình đọc PDF
  /// hiện nay kiểm được) kèm chữ ký ML-DSA gắn chặt vào nó.
  ///
  /// Không truyền [pin]: hai lần chạm vân tay (khoá trên thẻ, rồi khoá
  /// ML-DSA), [onFingerprint] nhận lời nhắc trước mỗi lần. Hai applet có PIN
  /// và ngón đăng ký **riêng**: [pin] dùng cho cả hai, [mlDsaPin] là PIN của
  /// applet ML-DSA nếu khác (hoặc khi chỉ muốn ký phần ML-DSA bằng PIN).
  ///
  /// [openPgpAid]: applet OpenPGP giữ khoá RSA/ECC, mặc định là applet vân
  /// tay. [mlDsaCertificate] (DER): đính kèm chứng thư ML-DSA; bỏ trống thì
  /// lấy chứng thư trong thiết bị nếu có.
  static Future<ServiceResult<Uint8List>> signPdfHybridMlDsa({
    required Uint8List pdfBytes,
    String reason = 'Ký duyệt!',
    String location = '',
    PdfSignatureConfig? signatureConfig,
    FingerprintPromptCallback? onFingerprint,
    String? pin,
    String? mlDsaPin,
    String openPgpAid = OpenPgpCard.bmcFingerprintAid,
    Uint8List? mlDsaCertificate,
    List<Uint8List> chain = const [],
    String? readerHint,
  }) =>
      _pqcGuard(() => PdfSigner.signWithSUsbPro(
            pdf: pdfBytes,
            info: PdfSignatureInfo(
              reason: reason,
              location: location,
              appearance: signatureConfig ?? const PdfSignatureConfig(),
            ),
            pin: pin,
            mlDsaPin: mlDsaPin,
            openPgpAid: openPgpAid,
            mlDsaCertificate: mlDsaCertificate,
            chain: chain,
            readerHint: readerHint,
            onFingerprint: onFingerprint,
          ));

  /// Ký PDF bằng **chỉ ML-DSA** (RFC 9882) với S-USB Pro. Một lần chạm vân
  /// tay, hoặc [pin] của applet ML-DSA.
  ///
  /// [certificate]: chứng thư X.509 ML-DSA (DER) của khoá trong thiết bị; bỏ
  /// trống thì đọc từ thiết bị. Adobe Reader và các trình đọc phổ biến chưa
  /// kiểm được loại chữ ký này: cần tương thích thì dùng [signPdfHybridMlDsa].
  static Future<ServiceResult<Uint8List>> signPdfWithMlDsa({
    required Uint8List pdfBytes,
    String reason = 'Ký duyệt!',
    String location = '',
    PdfSignatureConfig? signatureConfig,
    FingerprintPromptCallback? onFingerprint,
    String? pin,
    Uint8List? certificate,
    List<Uint8List> chain = const [],
    String? readerHint,
  }) =>
      _pqcGuard(() => PdfSigner.signMlDsaWithSUsbPro(
            pdf: pdfBytes,
            info: PdfSignatureInfo(
              reason: reason,
              location: location,
              appearance: signatureConfig ?? const PdfSignatureConfig(),
            ),
            pin: pin,
            certificate: certificate,
            chain: chain,
            readerHint: readerHint,
            onFingerprint: onFingerprint,
          ));

  static Future<ServiceResult<T>> _pqcGuard<T>(Future<T> Function() body) async {
    try {
      return ServiceResult.success(await body());
    } on PgpCardException catch (e) {
      return ServiceResult.fromPgpCardException(e);
    } on FormatException catch (e) {
      // Chứng thư truyền vào không đọc được.
      return ServiceResult.failure(
          status: CardStatus.invalidParameters, message: e.message);
    } catch (e) {
      return _pdfError(e);
    }
  }

  static Future<ServiceResult<T>> _pkcs11Guard<T>(Future<T> Function() body) async {
    try {
      return ServiceResult.success(await body());
    } on PlatformException catch (e) {
      return ServiceResult.fromPlatformException(e);
    } on MissingPluginException {
      return ServiceResult.failure(
        status: CardStatus.operationNotSupported,
        message: 'Ký qua PKCS#11 hiện chỉ hỗ trợ trên Windows',
      );
    } on FormatException catch (e) {
      // Không giải mã được phản hồi của lớp native (thường là thông báo lỗi
      // không phải UTF-8). Lỗi dữ liệu đầu vào đã được đổi thành
      // PlatformException(INVALID_PARAMETERS) tại chỗ phát sinh.
      return ServiceResult.failure(
        status: CardStatus.unknownError,
        message: 'Token báo lỗi nhưng không đọc được nội dung lỗi (${e.message}).',
      );
    } catch (e) {
      return ServiceResult.failure(status: CardStatus.unknownError, message: e.toString());
    }
  }
}

/// Phiên đăng nhập USB token (PKCS#11): nhập PIN một lần, ký/giải mã nhiều
/// lần. Tạo bằng [Nfcsigner.pkcs11OpenSession]; phải [close] khi xong.
class Pkcs11Session {
  Pkcs11Session._(this._id, this.certificate, this._idleTimeout) {
    _armIdleTimer();
  }

  final int _id;
  final Duration? _idleTimeout;
  Timer? _idleTimer;
  int _busy = 0;
  bool _closed = false;

  /// Chứng thư dùng mặc định cho các thao tác trong phiên.
  final Pkcs11Certificate certificate;

  bool get isClosed => _closed;

  /// Ký DigestInfo — như [Nfcsigner.pkcs11Sign]. [withCertificate]: dùng khóa
  /// của chứng thư khác trên cùng token.
  Future<ServiceResult<({Uint8List signature, Uint8List certificate})>> sign(
    Uint8List dataToSign, {
    Pkcs11Certificate? withCertificate,
  }) =>
      Nfcsigner._pkcs11Guard(() => _run(() => Nfcsigner._pkcs11SignWith(
            withCertificate ?? certificate,
            dataToSign,
            (args) => Nfcsigner._channel
                .invokeMethod('pkcs11SessionSign', {'sessionId': _id, ...args}),
          )));

  /// Giải mã RSA PKCS#1 v1.5 — như [Nfcsigner.pkcs11Decrypt].
  Future<ServiceResult<Uint8List>> decrypt(
    Uint8List encryptedData, {
    Pkcs11Certificate? withCertificate,
  }) =>
      Nfcsigner._pkcs11Guard(() => _run(() async => Nfcsigner._nonEmpty(
            await Nfcsigner._channel.invokeMethod('pkcs11SessionDecrypt', {
              'sessionId': _id,
              'keyId': (withCertificate ?? certificate).id,
              'mechanism': 'RSA_PKCS',
              'encryptedData': encryptedData,
            }),
            'Token không trả về dữ liệu giải mã',
          )));

  /// Ký PDF — như [Nfcsigner.signPdfWithPkcs11], không hỏi lại PIN.
  Future<ServiceResult<Uint8List>> signPdf({
    required Uint8List pdfBytes,
    String reason = 'Ký duyệt!',
    String location = '',
    PdfSignatureConfig? signatureConfig,
  }) =>
      Nfcsigner._signPdfWith(
        pdfBytes: pdfBytes,
        reason: reason,
        location: location,
        config: signatureConfig ?? const PdfSignatureConfig(),
        sign: sign,
      );

  /// Ký XML — như [Nfcsigner.signXmlWithPkcs11], không hỏi lại PIN.
  Future<ServiceResult<String>> signXml({
    required String xmlContent,
    XmlSignatureConfig? signatureConfig,
  }) =>
      Nfcsigner._signXmlWithPkcs11(xmlContent, certificate, signatureConfig, sign);

  /// Đăng xuất và đóng phiên. Gọi nhiều lần không sao.
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    _idleTimer?.cancel();
    try {
      await Nfcsigner._channel.invokeMethod('pkcs11CloseSession', {'sessionId': _id});
    } catch (_) {
      // Token đã bị rút hoặc phiên đã mất: không còn gì để đóng.
    }
  }

  /// Chạy một thao tác trên phiên: không để hẹn giờ rảnh đóng phiên giữa
  /// chừng (người dùng có thể đang nhập PIN trên thiết bị), hẹn lại khi xong.
  Future<T> _run<T>(Future<T> Function() op) async {
    if (_closed) {
      throw PlatformException(code: 'INVALID_PARAMETERS', message: 'Phiên PKCS#11 đã đóng.');
    }
    _busy++;
    _idleTimer?.cancel();
    try {
      return await op();
    } finally {
      _busy--;
      _armIdleTimer();
    }
  }

  void _armIdleTimer() {
    final timeout = _idleTimeout;
    if (timeout == null || _closed || _busy > 0) return;
    _idleTimer?.cancel();
    _idleTimer = Timer(timeout, close);
  }
}

class _CardSigningFailed implements Exception {
  const _CardSigningFailed();
}
