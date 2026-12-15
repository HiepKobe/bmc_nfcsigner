import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/digests/sha256.dart';

import '../../models/card_status.dart';
import '../../models/pdf_signature_config.dart';
import '../card_prompt.dart';
import '../openpgp/apdu.dart';
import '../openpgp/bytes.dart';
import '../openpgp/card_key.dart';
import '../openpgp/fingerprint.dart';
import '../openpgp/openpgp_card.dart';
import '../pqc/pqc_card.dart';
import '../x509/der.dart';
import '../x509/x509_certificate.dart';
import 'pdf_incremental_signer.dart';
import 'signature_appearance.dart';

// ─── OID ───────────────────────────────────────────────────────────

const _oidData = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
const _oidSignedData = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
const _oidContentType = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03];
const _oidMessageDigest = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04];
const _oidSigningCertV2 = [
  0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x02, 0x2F, //
];

const _oidRsaEncryption = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];

/// Cung OID riêng của định dạng lai này, dạng UUID (`2.25.<uuid>`, ITU-T
/// X.667) nên không cần đăng ký: UUID fe673767-b608-4ac7-b9e0-bc29762cc56b.
final List<int> _hybridArc = () {
  var v = BigInt.parse('fe673767b6084ac7b9e0bc29762cc56b', radix: 16);
  final rev = <int>[];
  final mask = BigInt.from(0x7F);
  do {
    rev.add((v & mask).toInt() | (rev.isEmpty ? 0 : 0x80));
    v >>= 7;
  } while (v > BigInt.zero);
  return [0x69, ...rev.reversed];
}();

// ─── API ───────────────────────────────────────────────────────────

/// Thông tin của chữ ký PDF.
class PdfSignatureInfo {
  final String? signerName;
  final String? reason;
  final String? location;
  final String? contact;

  /// Thời điểm ký ghi trong chữ ký (giờ của máy, không phải dấu thời gian
  /// được chứng thực). Mặc định là lúc gọi hàm.
  final DateTime? signingTime;

  /// Trang đặt trường chữ ký (từ 1) khi không có [appearance].
  final int page;

  /// Hình hiển thị trên trang, như ở `Nfcsigner.signPdf`: vị trí, ảnh, trang
  /// (`pageNumber` thay cho [page]). `null`: chữ ký không có hình.
  ///
  /// `signerName`, `contact` và `signDate` của cấu hình được dùng khi các
  /// trường tương ứng ở đây để trống.
  final PdfSignatureConfig? appearance;

  const PdfSignatureInfo({
    this.signerName,
    this.reason,
    this.location,
    this.contact,
    this.signingTime,
    this.page = 1,
    this.appearance,
  });
}

/// Phần hậu lượng tử của chữ ký lai.
class PdfMlDsaSigner {
  /// Khoá công khai ML-DSA (đọc từ `PqcCard.getPublicKey`).
  final MlDsaPublicKey publicKey;

  /// Ký `message` bằng ML-DSA thuần với `context` đã cho — ví dụ
  /// `(m, ctx) => pqc.signWithFingerprint(m, context: ctx)`.
  final Future<Uint8List> Function(Uint8List message, List<int> context) sign;

  /// Chứng thư X.509 của khoá ML-DSA (nếu có): được đính vào chữ ký.
  final Uint8List? certificate;

  const PdfMlDsaSigner(
      {required this.publicKey, required this.sign, this.certificate});
}

/// Ký PDF thuần Dart theo PAdES (CMS, `ETSI.CAdES.detached`), có thể kèm chữ
/// ký hậu lượng tử ML-DSA trong cùng một chữ ký ("ký lai").
///
/// **Ký lai hoạt động thế nào.** PDF chỉ có *một* chữ ký CMS, ký bằng khoá
/// RSA/ECC truyền thống: Adobe Reader và các trình đọc hiện nay kiểm được như
/// mọi chữ ký PAdES. Trong chữ ký đó có thêm hai thuộc tính riêng:
///
/// - thuộc tính **được ký** `hybridPqcBinding` (`2.25.<uuid>.1`): thuật toán
///   ML-DSA và SHA-256 của khoá công khai ML-DSA. Chữ ký truyền thống vì thế
///   cam kết "tài liệu này còn một chữ ký ML-DSA của khoá X";
/// - thuộc tính **không ký** `hybridPqcSignature` (`2.25.<uuid>.2`): khoá công
///   khai ML-DSA và chữ ký ML-DSA trên đúng khối `signedAttrs` (DER) mà khoá
///   truyền thống ký, với context [hybridContext]. Khối này chứa mã băm tài
///   liệu, mã băm chứng thư truyền thống và mã băm khoá ML-DSA, nên chữ ký
///   ML-DSA phủ toàn bộ tài liệu và gắn với danh tính trong chứng thư.
///
/// Trình đọc cũ bỏ qua thuộc tính lạ; [PdfSignatureVerifier] kiểm cả hai. Gỡ
/// chữ ký ML-DSA khỏi file bị phát hiện, vì cam kết nằm trong phần được ký.
/// Đây là định dạng riêng (chưa có chuẩn PAdES lai), CMS thuần ML-DSA theo
/// RFC 9882 sẽ thay được nó khi trình đọc hỗ trợ.
class PdfSigner {
  PdfSigner._();

  /// Context ML-DSA của chữ ký lai.
  static const String hybridContext = 'BMC-PDF-HYBRID-v1';

  /// OID (đã mã hoá) của hai thuộc tính lai.
  static List<int> get bindingAttributeOid => [..._hybridArc, 1];
  static List<int> get signatureAttributeOid => [..._hybridArc, 2];

  /// Ký [pdf] và trả về file đã ký (bản gốc + một bản cập nhật gia tăng, nên
  /// các chữ ký có sẵn vẫn còn hiệu lực).
  ///
  /// [certificate] là chứng thư X.509 (DER) của khoá truyền thống;
  /// [signDigest] ký giá trị băm bằng khoá đó và trả chữ ký thô như
  /// `OpenPgpCard.signDigest` (RSA PKCS#1 v1.5, hoặc ECDSA `r ‖ s`). Hàm băm
  /// chọn theo khoá trong chứng thư: SHA-256 cho RSA và P-256, SHA-384/512
  /// cho đường cong lớn hơn. [chain] là các chứng thư CA đính kèm.
  ///
  /// Có [mlDsa] thì thành chữ ký lai; không thì là PAdES truyền thống.
  static Future<Uint8List> sign({
    required Uint8List pdf,
    required Uint8List certificate,
    required Future<Uint8List> Function(Uint8List digest) signDigest,
    List<Uint8List> chain = const [],
    PdfMlDsaSigner? mlDsa,
    PdfSignatureInfo info = const PdfSignatureInfo(),
  }) {
    final cert = X509Certificate(certificate);
    final key = cert.classicalPublicKey;
    if (key == null) {
      throw ArgumentError(cert.isMlDsa
          ? 'Chứng thư mang khoá ML-DSA: dùng PdfSigner.signMlDsa'
          : 'Chứng thư không mang khoá RSA/EC');
    }
    final hash = switch (key) {
      RsaCardPublicKey() => HashAlgorithm.sha256,
      EcCardPublicKey(:final curve) => curve.defaultHash,
    };
    final ctx = utf8.encode(hybridContext);
    return _signPdf(
      pdf: pdf,
      cert: cert,
      certificates: [
        certificate,
        ...chain,
        if (mlDsa?.certificate != null) mlDsa!.certificate!,
      ],
      info: info,
      hash: hash,
      digestAlgorithm: derSequence([derOid(hashOid(hash)), const [0x05, 0x00]]),
      extraReserve: mlDsa == null
          ? 0
          : mlDsa.publicKey.parameterSet.signatureLength +
              mlDsa.publicKey.spkiDer.length +
              200,
      extraSignedAttrs: [
        if (mlDsa != null)
          derSequence([
            derOid(bindingAttributeOid),
            derEncode(
                0x31,
                derSequence([
                  derSequence([derOid(mlDsaOid(mlDsa.publicKey.parameterSet))]),
                  derOctets(mlDsa.publicKey.keyId),
                ])),
          ]),
      ],
      signer: (signedAttrs) async {
        final digest = hash.hash(signedAttrs);
        final rawSig = await signDigest(digest);
        if (!key.verifyDigest(digest, rawSig)) {
          throw const PgpCardException(CardStatus.integrityError,
              'Chữ ký không khớp khoá trong chứng thư: chứng thư không phải của khoá ký này');
        }
        Uint8List? unsignedAttrs;
        if (mlDsa != null) {
          final pq = await mlDsa.sign(signedAttrs, ctx);
          if (!mlDsa.publicKey.verify(signedAttrs, pq, context: ctx)) {
            throw const PgpCardException(CardStatus.integrityError,
                'Chữ ký ML-DSA không kiểm được với khoá công khai đã cho');
          }
          unsignedAttrs = derSetOf([
            derSequence([
              derOid(signatureAttributeOid),
              derEncode(
                  0x31,
                  derSequence([
                    const [0x02, 0x01, 0x01],
                    mlDsa.publicKey.spkiDer,
                    derOctets(pq),
                  ])),
            ])
          ], tag: 0xA1);
        }
        return switch (key) {
          RsaCardPublicKey() => (
              derSequence([derOid(rsaSignatureOid(hash)), const [0x05, 0x00]]),
              rawSig,
              unsignedAttrs
            ),
          EcCardPublicKey() => (
              derSequence([derOid(ecdsaSignatureOid(hash))]),
              EcdsaSignature.rawToDer(rawSig),
              unsignedAttrs
            ),
        };
      },
    );
  }

  /// Ký [pdf] bằng **chỉ ML-DSA**, theo RFC 9882 (ML-DSA trong CMS) và PAdES.
  ///
  /// [certificate] là chứng thư X.509 (DER) mang khoá ML-DSA theo RFC 9881.
  /// [sign] ký thông điệp bằng ML-DSA thuần với context đã cho (luôn là rỗng,
  /// như RFC 9882 quy định) — ví dụ
  /// `(m, ctx) => pqc.signWithFingerprint(m, context: ctx)`.
  ///
  /// Theo RFC 9882: `signatureAlgorithm` là `id-ml-dsa-44/65/87` không tham
  /// số, chữ ký tính trên DER của `signedAttrs`, hàm băm tài liệu là SHA-512
  /// (không tham số).
  ///
  /// Trình đọc PDF phổ biến (Adobe Reader…) hiện **chưa** kiểm được chữ ký
  /// này; cần tương thích thì dùng ký lai ([sign] với `mlDsa`).
  static Future<Uint8List> signMlDsa({
    required Uint8List pdf,
    required Uint8List certificate,
    required Future<Uint8List> Function(Uint8List message, List<int> context)
        sign,
    List<Uint8List> chain = const [],
    PdfSignatureInfo info = const PdfSignatureInfo(),
  }) {
    final cert = X509Certificate(certificate);
    final key = cert.mlDsaPublicKey;
    if (key == null) {
      throw ArgumentError('Chứng thư không mang khoá ML-DSA');
    }
    return _signPdf(
      pdf: pdf,
      cert: cert,
      certificates: [certificate, ...chain],
      info: info,
      hash: HashAlgorithm.sha512,
      digestAlgorithm: derSequence([derOid(hashOid(HashAlgorithm.sha512))]),
      extraReserve: key.parameterSet.signatureLength,
      extraSignedAttrs: const [],
      signer: (signedAttrs) async {
        final sig = await sign(signedAttrs, const []);
        if (!key.verify(signedAttrs, sig)) {
          throw const PgpCardException(CardStatus.integrityError,
              'Chữ ký ML-DSA không khớp khoá trong chứng thư: chứng thư không phải của khoá ký này');
        }
        return (derSequence([derOid(mlDsaOid(key.parameterSet))]), sig, null);
      },
    );
  }

  /// Phần chung: chừa chỗ trong PDF, băm, dựng CMS SignedData một người ký.
  /// [signer] nhận DER của signedAttrs (tag SET) và trả
  /// `(signatureAlgorithm, signature, unsignedAttrs [1])`.
  static Future<Uint8List> _signPdf({
    required Uint8List pdf,
    required X509Certificate cert,
    required List<Uint8List> certificates,
    required PdfSignatureInfo info,
    required HashAlgorithm hash,
    required Uint8List digestAlgorithm,
    required int extraReserve,
    required List<Uint8List> extraSignedAttrs,
    required Future<(Uint8List, Uint8List, Uint8List?)> Function(
            Uint8List signedAttrs)
        signer,
  }) async {
    final certificate = cert.der;
    final reserve = 6000 +
        certificates.fold<int>(0, (s, c) => s + c.length) +
        extraReserve;

    // 1. Bản cập nhật gia tăng với chỗ trống cho chữ ký.
    final config = info.appearance;
    final time = info.signingTime ?? config?.signDate ?? DateTime.now();
    String? filled(String? v) => v == null || v.isEmpty ? null : v;
    final prepared = PdfIncrementalSigner.addPlaceholder(
      pdf: pdf,
      time: time,
      reservedBytes: reserve,
      subFilter: 'ETSI.CAdES.detached',
      field: PdfSignatureField(
        pageNumber: config?.pageNumber ?? info.page,
        x: config?.x ?? 0,
        y: config?.y ?? 0,
        width: config?.width ?? 0,
        height: config?.height ?? 0,
        signerName: filled(info.signerName) ??
            filled(config?.signerName) ??
            cert.subjectCommonName,
        reason: info.reason,
        location: info.location,
        contactInfo: info.contact ?? config?.contact,
        appearance: config == null
            ? null
            : await SignatureAppearanceRenderer.renderConfig(config,
                signDate: time, location: info.location),
      ),
    );
    final out = prepared.pdf;
    final cStart = prepared.contentsStart;
    final cEnd = prepared.contentsEnd;

    // 2. Băm và dựng CMS.
    final d = hash.newDigest()
      ..update(out, 0, cStart)
      ..update(out, cEnd, out.length - cEnd);
    final docDigest = Uint8List(hash.length);
    d.doFinal(docDigest, 0);

    final signedAttrs = derSetOf([
      derSequence([derOid(_oidContentType), derEncode(0x31, derOid(_oidData))]),
      derSequence(
          [derOid(_oidMessageDigest), derEncode(0x31, derOctets(docDigest))]),
      derSequence([
        derOid(_oidSigningCertV2),
        derEncode(
            0x31,
            derSequence([
              derSequence([
                derSequence([derOctets(SHA256Digest().process(certificate))])
              ])
            ])),
      ]),
      ...extraSignedAttrs,
    ]);

    final (sigAlg, sigValue, unsignedAttrs) = await signer(signedAttrs);

    final cms = derSequence([
      derOid(_oidSignedData),
      derEncode(
          0xA0,
          derSequence([
            const [0x02, 0x01, 0x01],
            derEncode(0x31, digestAlgorithm),
            derSequence([derOid(_oidData)]),
            derEncode(0xA0, Bytes.concat(certificates)),
            derEncode(
                0x31,
                derSequence([
                  const [0x02, 0x01, 0x01],
                  derSequence([cert.issuerDer, cert.serialDer]),
                  digestAlgorithm,
                  Bytes.concat([
                    [0xA0],
                    signedAttrs.sublist(1)
                  ]),
                  sigAlg,
                  derOctets(sigValue),
                  if (unsignedAttrs != null) unsignedAttrs,
                ])),
          ])),
    ]);
    if (cms.length > reserve) {
      throw StateError('CMS dài ${cms.length} byte, vượt chỗ dành sẵn $reserve');
    }
    out.setAll(cStart + 1, latin1.encode(Bytes.hex(cms).toUpperCase()));
    return out;
  }

  /// Ký [pdf] bằng chỉ ML-DSA (RFC 9882) với khoá trong firmware S-USB Pro.
  ///
  /// [certificate] là chứng thư X.509 (DER) của khoá ML-DSA trên thiết bị. Bỏ
  /// trống thì đọc chứng thư đã nạp trong firmware ([PqcCard.readCertificate]);
  /// thiết bị chưa có chứng thư thì ném [CardStatus.operationNotSupported].
  /// Hàm từ chối chứng thư không phải của khoá đang nằm trong thiết bị.
  /// [pin] `null` thì mở khoá bằng vân tay.
  static Future<Uint8List> signMlDsaWithSUsbPro({
    required Uint8List pdf,
    Uint8List? certificate,
    String? pin,
    List<Uint8List> chain = const [],
    PdfSignatureInfo info = const PdfSignatureInfo(),
    String? readerHint,
    FingerprintPromptCallback? onFingerprint,
  }) async {
    final pqc = await PqcCard.connect(
        readerHint: readerHint,
        task: CardTask.signPdf,
        onFingerprint: onFingerprint);
    try {
      return await signMlDsaWithCard(
          pqc: pqc,
          pdf: pdf,
          certificate: certificate,
          pin: pin,
          chain: chain,
          info: info);
    } finally {
      await pqc.close();
    }
  }

  /// Như [signMlDsaWithSUsbPro] nhưng trên một [PqcCard] đã mở (không đóng nó).
  static Future<Uint8List> signMlDsaWithCard({
    required PqcCard pqc,
    required Uint8List pdf,
    Uint8List? certificate,
    String? pin,
    List<Uint8List> chain = const [],
    PdfSignatureInfo info = const PdfSignatureInfo(),
  }) async {
    final cert = certificate ?? await pqc.readCertificate();
    if (cert == null) {
      throw const PgpCardException(CardStatus.operationNotSupported,
          'Thiết bị chưa có chứng thư cho khoá ML-DSA');
    }
    final certKey = X509Certificate(cert).mlDsaPublicKey;
    if (certKey == null) {
      throw ArgumentError('Chứng thư không mang khoá ML-DSA');
    }
    final deviceKey = await pqc.getPublicKey();
    if (deviceKey.keyIdHex != certKey.keyIdHex) {
      throw const PgpCardException(CardStatus.invalidParameters,
          'Chứng thư không phải của khoá ML-DSA đang nằm trong thiết bị');
    }
    return signMlDsa(
      pdf: pdf,
      certificate: cert,
      chain: chain,
      info: info,
      sign: (message, context) => pin != null
          ? pqc.sign(message, pin: pin, context: context)
          : pqc.signWithFingerprint(message, context: context),
    );
  }

  /// Ký lai [pdf] bằng S-USB Pro: chữ ký truyền thống từ applet OpenPGP trên
  /// thẻ (chứng thư đọc từ khe ký), chữ ký ML-DSA từ applet PQC trong
  /// firmware. Hai applet được mở lần lượt trên cùng đầu đọc.
  ///
  /// [pin] `null` thì cả hai chữ ký mở khoá bằng **vân tay** (hai lần chạm,
  /// [onFingerprint] nhận lời nhắc mỗi lần; cần [openPgpAid] là applet có vân
  /// tay); có [pin] thì dùng PIN đó cho cả hai applet. Hai applet giữ PIN và
  /// ngón đăng ký riêng: [mlDsaPin] là PIN của applet ML-DSA khi khác [pin].
  static Future<Uint8List> signWithSUsbPro({
    required Uint8List pdf,
    String? pin,
    String? mlDsaPin,
    String openPgpAid = OpenPgpCard.bmcFingerprintAid,
    List<Uint8List> chain = const [],
    Uint8List? mlDsaCertificate,
    PdfSignatureInfo info = const PdfSignatureInfo(),
    String? readerHint,
    FingerprintPromptCallback? onFingerprint,
  }) async {
    // Đọc khoá ML-DSA trước: nó nằm trong phần mà khoá truyền thống ký.
    var pqc = await PqcCard.connect(
        readerHint: readerHint, task: CardTask.signPdf);
    final MlDsaPublicKey pqKey;
    var pqCertificate = mlDsaCertificate;
    try {
      pqKey = await pqc.getPublicKey();
      if (pqCertificate == null) {
        // Chứng thư ML-DSA trong firmware (nếu có) được đính kèm chữ ký.
        try {
          pqCertificate = await pqc.readCertificate();
        } on PgpCardException catch (e) {
          if (e.status != CardStatus.operationNotSupported) rethrow;
        }
      }
    } finally {
      await pqc.close();
    }

    final card = await OpenPgpCard.connect(
        aid: openPgpAid,
        readerHint: readerHint,
        task: CardTask.signPdf,
        onFingerprint: onFingerprint);
    try {
      final certificate = await card.readCertificate(CardKeySlot.signature);
      if (certificate == null) {
        throw const PgpCardException(CardStatus.operationNotSupported,
            'Thẻ chưa có chứng thư ở khe ký');
      }
      if (pin != null) await card.verifyPin(pin, scope: PinScope.signing);
      return await sign(
        pdf: pdf,
        certificate: certificate,
        chain: chain,
        info: info,
        signDigest: (digest) => pin != null
            ? card.signDigest(digest)
            : card.signDigestWithFingerprint(digest),
        mlDsa: PdfMlDsaSigner(
          publicKey: pqKey,
          certificate: pqCertificate,
          sign: (message, context) async {
            // Khoá truyền thống đã ký xong: đổi sang applet PQC.
            await card.close();
            pqc = await PqcCard.connect(
                readerHint: readerHint,
                task: CardTask.signPdf,
                onFingerprint: onFingerprint);
            final pqPin = mlDsaPin ?? pin;
            try {
              return pqPin != null
                  ? await pqc.sign(message, pin: pqPin, context: context)
                  : await pqc.signWithFingerprint(message, context: context);
            } finally {
              await pqc.close();
            }
          },
        ),
      );
    } finally {
      await card.close();
    }
  }
}

// ─── Kiểm chữ ký ───────────────────────────────────────────────────

/// Trạng thái phần ML-DSA của một chữ ký PDF.
enum PdfPqcStatus {
  /// Chữ ký truyền thống thường, không khai báo phần ML-DSA.
  absent,

  /// Có chữ ký ML-DSA hợp lệ, đúng khoá mà chữ ký truyền thống cam kết.
  valid,

  /// Có chữ ký ML-DSA nhưng sai (hoặc khoá không khớp cam kết).
  invalid,

  /// Chữ ký truyền thống cam kết có ML-DSA nhưng phần đó đã bị gỡ khỏi file.
  stripped,
}

/// Kết quả kiểm một chữ ký trong PDF.
class PdfSignatureCheck {
  /// Mã băm tài liệu khớp và chữ ký của người ký (RSA, ECDSA hoặc ML-DSA theo
  /// RFC 9882) đúng với khoá trong chứng thư.
  final bool signatureValid;

  /// Thuật toán của chữ ký chính: `RSA-4096`, `ECDSA P-384`, `ML-DSA-87`…
  final String? algorithm;

  /// Phần ML-DSA đi kèm của chữ ký lai ([PdfPqcStatus.absent] với chữ ký
  /// thuần ML-DSA: ở đó ML-DSA là chữ ký chính).
  final PdfPqcStatus pqc;

  /// Chữ ký phủ tới hết file (không có nội dung thêm vào sau khi ký).
  final bool coversWholeFile;

  /// Chứng thư của người ký (DER). **Không** được kiểm chuỗi tin cậy ở đây;
  /// dùng [X509Certificate.verifySignature] và chính sách của ứng dụng.
  final Uint8List? certificate;
  final String? signerCommonName;

  /// Khoá ML-DSA đã ký (chữ ký thuần ML-DSA hoặc phần ML-DSA của chữ ký lai).
  final MlDsaPublicKey? mlDsaKey;
  final String? error;

  const PdfSignatureCheck({
    required this.signatureValid,
    required this.pqc,
    required this.coversWholeFile,
    this.algorithm,
    this.certificate,
    this.signerCommonName,
    this.mlDsaKey,
    this.error,
  });

  /// Chữ ký chính là ML-DSA (RFC 9882).
  bool get isPureMlDsa => algorithm?.startsWith('ML-DSA') ?? false;

  /// Chữ ký chính là RSA/ECDSA và đúng.
  bool get classicalValid => signatureValid && !isPureMlDsa;

  /// Chữ ký lai: cả phần truyền thống và phần ML-DSA đều đúng.
  bool get hybridValid => classicalValid && pqc == PdfPqcStatus.valid;

  /// Tài liệu có một chữ ký ML-DSA đúng (thuần hoặc lai).
  bool get postQuantumValid =>
      signatureValid && (isPureMlDsa || pqc == PdfPqcStatus.valid);

  @override
  String toString() => 'PdfSignatureCheck($algorithm valid=$signatureValid, '
      'pqc=${pqc.name}, wholeFile=$coversWholeFile'
      '${error == null ? '' : ', error=$error'})';
}

/// Kiểm chữ ký PDF do [PdfSigner] tạo (và chữ ký CMS RSA/ECDSA có
/// `signedAttrs` nói chung): toàn vẹn tài liệu, chữ ký RSA/ECDSA, chữ ký thuần
/// ML-DSA (RFC 9882) và phần ML-DSA của chữ ký lai. Không kiểm chuỗi chứng thư, thu hồi hay dấu thời gian.
class PdfSignatureVerifier {
  PdfSignatureVerifier._();

  /// Kiểm mọi chữ ký trong [pdf], theo thứ tự xuất hiện.
  static List<PdfSignatureCheck> verify(Uint8List pdf) {
    final text = latin1.decode(pdf);
    final out = <PdfSignatureCheck>[];
    final re = RegExp(r'/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]');
    for (final m in re.allMatches(text)) {
      final r = [for (var i = 1; i <= 4; i++) int.parse(m.group(i)!)];
      if (r[0] != 0 || r[1] + 2 > r[2] || r[2] + r[3] > pdf.length) continue;
      if (pdf[r[1]] != 0x3C || pdf[r[2] - 1] != 0x3E) continue;
      try {
        out.add(_check(pdf, r));
      } catch (e) {
        out.add(PdfSignatureCheck(
            signatureValid: false,
            pqc: PdfPqcStatus.absent,
            coversWholeFile: r[2] + r[3] == pdf.length,
            error: '$e'));
      }
    }
    return out;
  }

  static PdfSignatureCheck _check(Uint8List pdf, List<int> r) {
    var hex = latin1.decode(Uint8List.sublistView(pdf, r[1] + 1, r[2] - 1));
    hex = hex.replaceAll(RegExp(r'\s'), '');
    final all = Bytes.fromHex(hex);
    final top = DerNode.at(all, 0);
    final sd = top.children[1].children[0].children;
    final certSet = sd.firstWhere((n) => n.tag == 0xA0).children;
    final si = sd.last.children.single.children;
    final sid = si[1];
    final digestOid = si[2].children[0].body;
    final hash = HashAlgorithm.values
        .firstWhere((h) => bytesEqual(hashOid(h), digestOid));
    final signedAttrsNode = si[3];
    if (signedAttrsNode.tag != 0xA0) {
      throw const FormatException('Chữ ký không có signedAttrs');
    }
    final signature = si[5].body;
    final unsignedNode = si.length > 6 && si[6].tag == 0xA1 ? si[6] : null;

    X509Certificate? cert;
    for (final c in certSet) {
      try {
        final x = X509Certificate(c.raw);
        if (bytesEqual(derSequence([x.issuerDer, x.serialDer]), sid.raw)) {
          cert = x;
        }
      } catch (_) {}
    }
    if (cert == null) {
      throw const FormatException('Không thấy chứng thư của người ký');
    }

    final signedAttrs = Uint8List.fromList(signedAttrsNode.raw)..[0] = 0x31;
    Uint8List? attr(DerNode set, List<int> oid) {
      for (final a in set.children) {
        final kv = a.children;
        if (bytesEqual(kv[0].body, oid)) return kv[1].children.single.raw;
      }
      return null;
    }

    final d = hash.newDigest()
      ..update(pdf, 0, r[1])
      ..update(pdf, r[2], r[3]);
    final docDigest = Uint8List(hash.length);
    d.doFinal(docDigest, 0);
    final md = attr(signedAttrsNode, _oidMessageDigest);
    var ok = md != null && bytesEqual(DerNode.at(md, 0).body, docDigest);

    // PAdES: signedAttrs phải cam kết đúng chứng thư ký.
    final scv2 = attr(signedAttrsNode, _oidSigningCertV2);
    if (scv2 != null) {
      final ess = DerNode.at(scv2, 0).children[0].children[0].children;
      final h = ess.firstWhere((n) => n.tag == 0x04).body;
      if (ess.first.tag == 0x04 &&
          !bytesEqual(h, SHA256Digest().process(cert.der))) {
        ok = false;
      }
    }

    final sigAlgOid = si[4].children[0].body;
    final String algorithm;
    final pure = cert.mlDsaPublicKey;
    if (pure != null) {
      // RFC 9882: chữ ký ML-DSA thuần, context rỗng, trên DER của signedAttrs.
      algorithm = pure.parameterSet.label;
      ok = ok &&
          bytesEqual(sigAlgOid, mlDsaOid(pure.parameterSet)) &&
          pure.verify(signedAttrs, Uint8List.fromList(signature));
    } else {
      final key = CardPublicKey.fromSpki(cert.spkiDer);
      final attrDigest = hash.hash(signedAttrs);
      switch (key) {
        case RsaCardPublicKey():
          algorithm = 'RSA-${key.bits}';
          ok = ok &&
              (bytesEqual(sigAlgOid, rsaSignatureOid(hash)) ||
                  bytesEqual(sigAlgOid, _oidRsaEncryption)) &&
              key.verifyDigest(attrDigest, signature);
        case EcCardPublicKey(:final curve):
          algorithm = 'ECDSA ${curve.displayName}';
          ok = ok &&
              bytesEqual(sigAlgOid, ecdsaSignatureOid(hash)) &&
              key.verifyDigest(attrDigest,
                  EcdsaSignature.derToRaw(signature, curve.fieldBytes));
      }
    }

    // Phần ML-DSA.
    var pqc = PdfPqcStatus.absent;
    MlDsaPublicKey? pqKey;
    final binding = attr(signedAttrsNode, PdfSigner.bindingAttributeOid);
    final pqAttr = unsignedNode == null
        ? null
        : attr(unsignedNode, PdfSigner.signatureAttributeOid);
    if (binding != null && pqAttr == null) {
      pqc = PdfPqcStatus.stripped;
    } else if (pqAttr != null) {
      pqc = PdfPqcStatus.invalid;
      try {
        final parts = DerNode.at(pqAttr, 0).children;
        pqKey = MlDsaPublicKey.fromSpki(Uint8List.fromList(parts[1].raw));
        final b = binding == null ? null : DerNode.at(binding, 0).children;
        final bound = b != null &&
            bytesEqual(b[0].children[0].body, mlDsaOid(pqKey.parameterSet)) &&
            bytesEqual(b[1].body, pqKey.keyId);
        if (bound &&
            pqKey.verify(signedAttrs, Uint8List.fromList(parts[2].body),
                context: utf8.encode(PdfSigner.hybridContext))) {
          pqc = PdfPqcStatus.valid;
        }
      } catch (_) {}
    }

    return PdfSignatureCheck(
      signatureValid: ok,
      algorithm: algorithm,
      pqc: pqc,
      coversWholeFile: r[2] + r[3] == pdf.length,
      certificate: cert.der,
      signerCommonName: cert.subjectCommonName,
      mlDsaKey: pqKey ?? pure,
    );
  }
}
