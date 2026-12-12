part of '../nfcsigner.dart';

/// Kết nối tới **USB token vân tay** (S-USB Pro, applet BMC có vân tay
/// [OpenPgpCard.bmcFingerprintAid]): quản lý vân tay và ký số bằng vân tay.
///
/// Lớp này bọc [OpenPgpCard] theo kiểu của các API `Nfcsigner.*` khác: mọi
/// hàm trả [ServiceResult] thay vì ném lỗi. Lỗi vân tay nằm ở
/// [ServiceResult.fingerprintFailure] và [ServiceResult.retriesLeft].
///
/// ```dart
/// final opened = await FingerprintToken.open(
///   onFingerprint: (p) => showBanner(p.message), // "Chạm ngón tay lên cảm biến để ký"
/// );
/// if (!opened.isSuccess) return showError(opened.message);
/// final token = opened.data!;
/// try {
///   final signed = await token.signPdf(pdfBytes: pdf, reason: 'Duyệt');
///   if (signed.fingerprintFailure == FingerprintFailure.notEnrolled) {
///     await token.enroll(pin: pin); // 4 lần chạm + 1 lần xác nhận
///   }
/// } finally {
///   await token.close();
/// }
/// ```
///
/// Mỗi lúc chỉ nên mở **một** kết nối tới thẻ: đóng token này trước khi gọi
/// các API APDU cũ (`Nfcsigner.generateSignature`, `signPdf`…).
class FingerprintToken {
  FingerprintToken._(this.card);

  /// Kết nối OpenPGP bên dưới, cho những việc lớp này chưa bọc (wrap/unwrap,
  /// giải mã, đổi PIN…). Không gọi [OpenPgpCard.close] trực tiếp: dùng [close].
  final OpenPgpCard card;

  Uint8List? _certificate;

  /// Mở kết nối tới applet vân tay.
  ///
  /// - [onFingerprint]: nhận lời nhắc chạm cảm biến (ký, đăng ký…) để hiện
  ///   lên giao diện. Lệnh chờ ngón tay chặn vài giây cho tới khi người dùng
  ///   chạm.
  /// - [task]: việc đang làm, cho lời nhắc chạm thẻ (Android:
  ///   [CardPrompt.events], iOS: câu trên sheet NFC).
  /// - [readerHint]: chọn đầu đọc PC/SC theo chuỗi con của tên (Windows /
  ///   Linux), ví dụ `'S-USB'`.
  /// - [transport]: transport tuỳ chỉnh (kiểm thử, đầu đọc riêng).
  static Future<ServiceResult<FingerprintToken>> open({
    FingerprintPromptCallback? onFingerprint,
    CardTask task = CardTask.sign,
    String? prompt,
    String? readerHint,
    ApduTransport? transport,
    Duration idleTimeout = const Duration(minutes: 5),
  }) =>
      _guard(() async {
        final card = await OpenPgpCard.connect(
          transport: transport,
          aid: OpenPgpCard.bmcFingerprintAid,
          task: task,
          prompt: prompt,
          readerHint: readerHint,
          idleTimeout: idleTimeout,
          onFingerprint: onFingerprint,
        );
        if (card.fingerprintStatus == null) {
          await card.close();
          throw const PgpCardException(CardStatus.appletNotSelected,
              'Thẻ không có applet vân tay của BMC (cần USB token S-USB Pro)');
        }
        return FingerprintToken._(card);
      });

  /// Mở token, chạy [body], rồi đóng — kể cả khi [body] lỗi.
  static Future<ServiceResult<T>> run<T>(
    Future<ServiceResult<T>> Function(FingerprintToken token) body, {
    FingerprintPromptCallback? onFingerprint,
    CardTask task = CardTask.sign,
    String? prompt,
    String? readerHint,
    ApduTransport? transport,
  }) async {
    final opened = await open(
      onFingerprint: onFingerprint,
      task: task,
      prompt: prompt,
      readerHint: readerHint,
      transport: transport,
    );
    if (!opened.isSuccess || opened.data == null) return Nfcsigner._failAs(opened);
    final token = opened.data!;
    try {
      return await body(token);
    } finally {
      await token.close();
    }
  }

  bool get isClosed => card.isClosed;

  /// Thông tin thẻ: thuật toán từng khe, số sê-ri, số lần thử PIN.
  CardInfo get info => card.info;

  /// Trạng thái vân tay đọc lúc kết nối / sau thao tác vân tay gần nhất.
  FingerprintStatus get status => card.fingerprintStatus!;

  /// Đóng kết nối, huỷ trạng thái PIN trên thẻ. Gọi nhiều lần an toàn.
  Future<void> close({String? message}) => card.close(message: message);

  // ─── Trạng thái & chứng thư ─────────────────────────────────────

  /// Đọc lại trạng thái vân tay (không cần PIN).
  Future<ServiceResult<FingerprintStatus>> readStatus() =>
      _guard(() async => (await card.readFingerprintStatus())!);

  /// Đọc lại trạng thái PIN (số lần thử còn lại), không cần PIN.
  Future<ServiceResult<PinStatus>> readPinStatus() => _guard(card.readPinStatus);

  /// Chứng thư X.509 (DER) của khoá ký, không cần PIN.
  Future<ServiceResult<Uint8List>> readCertificate() => _guard(_signingCertificate);

  Future<Uint8List> _signingCertificate() async {
    final cached = _certificate;
    if (cached != null) return cached;
    final der = await card.readCertificate(CardKeySlot.signature);
    if (der == null || der.isEmpty) {
      throw const PgpCardException(CardStatus.operationNotSupported,
          'Token chưa có chứng thư cho khoá ký (nạp bằng công cụ phát hành thẻ)');
    }
    return _certificate = der;
  }

  // ─── Quản lý vân tay ────────────────────────────────────────────

  /// Đăng ký vân tay (cần PIN người dùng). Applet có một khe: đăng ký lại là
  /// thay ngón cũ. Người dùng chạm cảm biến 4 lần + 1 lần xác nhận;
  /// `onFingerprint` báo từng bước.
  Future<ServiceResult<FingerprintStatus>> enroll(
          {required String pin, int? slot, int attemptsPerTouch = 3}) =>
      _guard(() => card.enrollFingerprint(
          pin: pin, slot: slot, attemptsPerTouch: attemptsPerTouch));

  /// Xoá ngón ở khe [slot] (cần PIN người dùng).
  Future<ServiceResult<FingerprintStatus>> deleteFingerprint(
          {required String pin, int slot = 0}) =>
      _guard(() => card.deleteFingerprint(pin: pin, slot: slot));

  /// Quản trị: đặt chế độ mở khoá chung cho ký / giải mã / xác thực
  /// ([FingerprintMode.pinOnly], [FingerprintMode.pinOrFinger],
  /// [FingerprintMode.fingerOnly]) và số lần thử; cũng là cách mở khoá vân
  /// tay đã bị khoá.
  Future<ServiceResult<FingerprintStatus>> setPolicy(
          {required String adminPin, required FingerprintMode mode, int maxTries = 5}) =>
      _guard(() => card.setFingerprintPolicy(
          adminPin: adminPin, signMode: mode, maxTries: maxTries));

  /// Quản trị: xoá mọi ngón đã đăng ký.
  Future<ServiceResult<FingerprintStatus>> deleteAllFingerprints(
          {required String adminPin}) =>
      _guard(() => card.deleteAllFingerprints(adminPin: adminPin));

  /// Quản trị: ghép thẻ với S-USB đang cắm (một lần lúc phát hành, hoặc khi
  /// đổi sang S-USB khác / S-USB bị factory reset).
  Future<ServiceResult<FingerprintStatus>> pairWithDevice({required String adminPin}) =>
      _guard(() => card.pairWithDevice(adminPin: adminPin));

  // ─── Ký ─────────────────────────────────────────────────────────

  /// Ký một DigestInfo (như [Nfcsigner.generateSignature]) bằng vân tay, trả
  /// về chữ ký và chứng thư của khoá ký.
  ///
  /// Truyền [pin] để ký bằng PIN thay vì vân tay (chế độ "PIN hoặc vân tay"):
  /// dùng khi vân tay bị khoá ([FingerprintFailure.blocked]) hoặc đầu đọc
  /// không có cảm biến ([FingerprintFailure.noSensor]). Ký bằng PIN đúng cũng
  /// mở khoá vân tay.
  ///
  /// Chữ ký: RSA PKCS#1 v1.5; ECDSA dạng `r ‖ s`. Chữ ký được thư viện kiểm
  /// bằng khoá công khai của thẻ trước khi trả về.
  Future<ServiceResult<({Uint8List signature, Uint8List certificate})>> sign(
    Uint8List digestInfo, {
    String? pin,
  }) =>
      _guard(() => _sign(digestInfo, pin));

  Future<({Uint8List signature, Uint8List certificate})> _sign(
      Uint8List digestInfo, String? pin) async {
    final Uint8List hash;
    try {
      hash = SignatureVerifier.hashFromDigestInfo(digestInfo);
    } on FormatException catch (e) {
      throw PgpCardException(CardStatus.invalidParameters, 'DigestInfo không hợp lệ: ${e.message}');
    }
    // Đọc chứng thư trước (không cần PIN / chạm), để không bắt người dùng
    // chạm cảm biến rồi mới báo thiếu chứng thư.
    final certificate = await _signingCertificate();
    final Uint8List signature;
    if (pin != null) {
      await card.verifyPin(pin, scope: PinScope.signing);
      signature = await card.signDigest(hash);
    } else {
      signature = await card.signDigestWithFingerprint(hash);
    }
    return (signature: signature, certificate: certificate);
  }

  /// Ký PDF bằng vân tay (phần PDF chạy trên Dart như [Nfcsigner.signPdf]
  /// trên iOS/macOS). [pin]: ký bằng PIN thay vân tay, xem [sign].
  Future<ServiceResult<Uint8List>> signPdf({
    required Uint8List pdfBytes,
    String reason = 'Ký duyệt!',
    String location = '',
    PdfSignatureConfig? signatureConfig,
    String? pin,
  }) =>
      Nfcsigner._signPdfWith(
        pdfBytes: pdfBytes,
        reason: reason,
        location: location,
        config: signatureConfig ?? const PdfSignatureConfig(),
        sign: (digestInfo) => sign(digestInfo, pin: pin),
      );

  /// Ký XML (XML-DSig) bằng vân tay. Khoá EC tự dùng SignatureMethod
  /// `ecdsa-sha256`. [pin]: ký bằng PIN thay vân tay, xem [sign].
  Future<ServiceResult<String>> signXml({
    required String xmlContent,
    XmlSignatureConfig? signatureConfig,
    String? pin,
  }) =>
      Nfcsigner._signXmlWith(
        xmlContent,
        switch (card.info.algorithmOf(CardKeySlot.signature)) {
          RsaAlgorithm() => PublicKeyAlgorithm.rsa,
          EcAlgorithm() => PublicKeyAlgorithm.ec,
          UnknownAlgorithm() => PublicKeyAlgorithm.unknown,
        },
        signatureConfig,
        (digestInfo) => sign(digestInfo, pin: pin),
      );

  // ─── Lỗi ────────────────────────────────────────────────────────

  static Future<ServiceResult<T>> _guard<T>(Future<T> Function() body) async {
    try {
      return ServiceResult.success(await body());
    } on PgpCardException catch (e) {
      return ServiceResult.fromPgpCardException(e);
    } on ArgumentError catch (e) {
      return ServiceResult.failure(
          status: CardStatus.invalidParameters, message: '${e.message}');
    } catch (e) {
      return ServiceResult.failure(status: CardStatus.unknownError, message: e.toString());
    }
  }
}
