import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/digests/sha256.dart';

import '../../models/card_status.dart';
import '../card_prompt.dart';
import '../openpgp/apdu.dart';
import '../openpgp/bytes.dart';
import '../openpgp/fingerprint.dart';
import '../openpgp/openpgp_card.dart' show PinStatus;
import '../openpgp/transport_factory.dart';
import '../x509/x509_certificate.dart';
import 'mldsa.dart';

/// Khoá công khai ML-DSA đọc từ S-USB Pro.
class MlDsaPublicKey {
  final MlDsaParameterSet parameterSet;

  /// Khoá công khai dạng thô theo FIPS 204 (1312 / 1952 / 2592 byte).
  final Uint8List bytes;

  MlDsaPublicKey(this.parameterSet, this.bytes) {
    if (bytes.length != parameterSet.publicKeyLength) {
      throw ArgumentError('Khoá công khai ${parameterSet.label} phải dài '
          '${parameterSet.publicKeyLength} byte');
    }
  }

  /// `tr = SHAKE256(pk, 64)`.
  Uint8List get hash => MlDsa.publicKeyHash(bytes);

  /// SubjectPublicKeyInfo (DER) theo RFC 9881: OID `2.16.840.1.101.3.4.3.17`
  /// (ML-DSA-44), `.18` (ML-DSA-65), `.19` (ML-DSA-87), không có tham số.
  Uint8List get spkiDer {
    final oidLast = switch (parameterSet) {
      MlDsaParameterSet.mlDsa44 => 0x11,
      MlDsaParameterSet.mlDsa65 => 0x12,
      MlDsaParameterSet.mlDsa87 => 0x13,
    };
    final alg = [
      0x30, 0x0B, 0x06, 0x09, //
      0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, oidLast,
    ];
    final bitLen = bytes.length + 1;
    final bitString = [0x03, 0x82, bitLen >> 8, bitLen & 0xFF, 0x00, ...bytes];
    final body = alg.length + bitString.length;
    return Bytes.concat([
      [0x30, 0x82, body >> 8, body & 0xFF],
      alg,
      bitString,
    ]);
  }

  /// Tên cũ của [spkiDer].
  Uint8List get spki => spkiDer;

  /// Định danh khoá: SHA-256 của [spkiDer] (cùng cách với `CardPublicKey`).
  Uint8List get keyId => SHA256Digest().process(spkiDer);

  String get keyIdHex => Bytes.hex(keyId);

  /// Đọc lại từ [spkiDer] — để ứng dụng lưu khoá rồi nạp lại không cần thiết
  /// bị.
  factory MlDsaPublicKey.fromSpki(Uint8List der) {
    for (final p in MlDsaParameterSet.values) {
      if (der.length != p.publicKeyLength + 22) continue;
      final key = MlDsaPublicKey(p, Uint8List.fromList(der.sublist(22)));
      if (Bytes.constantTimeEquals(key.spkiDer, der)) return key;
    }
    throw const FormatException('Không phải SubjectPublicKeyInfo của ML-DSA');
  }

  /// ML-DSA.Verify(pk, M, σ, ctx) — kiểm chữ ký ngay trên máy.
  bool verify(List<int> message, Uint8List signature,
          {List<int> context = const []}) =>
      MlDsa.verify(parameterSet, bytes, message, signature, context: context);

  @override
  String toString() => '${parameterSet.label}($keyIdHex)';
}

/// Trạng thái của applet PQC (lệnh `80 10`, đọc không cần PIN).
class PqcStatus {
  final int version;

  /// Bộ tham số của khoá đang có; `null` nếu chưa sinh khoá.
  final MlDsaParameterSet? parameterSet;

  /// Cách mở khoá ký: chỉ PIN, PIN hoặc vân tay, chỉ vân tay.
  final FingerprintMode mode;
  final int fingerprintMaxTries;
  final int fingerprintTriesLeft;
  final int pinTriesLeft;
  final int adminPinTriesLeft;

  /// Đã đăng ký ngón tay.
  final bool isEnrolled;

  /// Số chữ ký đã tạo từ khi sinh khoá.
  final int signatureCount;

  const PqcStatus({
    required this.version,
    required this.parameterSet,
    required this.mode,
    required this.fingerprintMaxTries,
    required this.fingerprintTriesLeft,
    required this.pinTriesLeft,
    required this.adminPinTriesLeft,
    required this.isEnrolled,
    required this.signatureCount,
  });

  /// `[bản][alg][chính sách][lượt vân tay tối đa][còn][PW1][PW3][đã có ngón]`
  /// `[bộ đếm chữ ký 4 byte BE][…]`
  factory PqcStatus.parse(Uint8List d) {
    if (d.length < 12) {
      throw const PgpCardException(CardStatus.communicationError,
          'Trạng thái applet PQC quá ngắn');
    }
    return PqcStatus(
      version: d[0],
      parameterSet: MlDsaParameterSet.fromId(d[1]),
      mode: FingerprintMode.fromByte(d[2]),
      fingerprintMaxTries: d[3],
      fingerprintTriesLeft: d[4],
      pinTriesLeft: d[5],
      adminPinTriesLeft: d[6],
      isEnrolled: d[7] != 0,
      signatureCount: (d[8] << 24) | (d[9] << 16) | (d[10] << 8) | d[11],
    );
  }

  bool get hasKey => parameterSet != null;

  /// Ký được bằng vân tay ngay bây giờ, không cần PIN.
  bool get canSignWithFinger =>
      hasKey &&
      mode != FingerprintMode.pinOnly &&
      isEnrolled &&
      fingerprintTriesLeft > 0;

  /// Ký được bằng PIN (chế độ "chỉ vân tay" thì không).
  bool get canSignWithPin =>
      hasKey && mode != FingerprintMode.fingerOnly && pinTriesLeft > 0;

  @override
  String toString() => 'PqcStatus(${parameterSet?.label ?? 'chưa có khoá'}, '
      '${mode.name}, vân tay $fingerprintTriesLeft/$fingerprintMaxTries, '
      'PIN còn $pinTriesLeft, enrolled=$isEnrolled, '
      'đã ký $signatureCount)';
}

/// Ký số hậu lượng tử ML-DSA (FIPS 204) bằng S-USB Pro.
///
/// Khoá bí mật nằm trong vi điều khiển của S-USB Pro và phép ký chạy trong
/// firmware; thẻ JCOP không tham gia. Đây là applet riêng (AID
/// [appletAid]) với bộ lệnh riêng, **không phải** applet OpenPGP, nên dùng
/// lớp này thay cho `OpenPgpCard`.
///
/// Các hàm đặt tên như `OpenPgpCard`: đọc khoá công khai, ký bằng PIN hoặc vân
/// tay, quản lý PIN và ngón tay. Sinh khoá và nạp chứng thư do ứng dụng cấp
/// phát (BMC Card Issuer) làm.
///
/// ```dart
/// final card = await PqcCard.connect(
///     onFingerprint: (p) => showHint(p.message));
/// try {
///   final key = await card.getPublicKey();
///   final sig = await card.signWithFingerprint(utf8.encode('nội dung'));
///   assert(key.verify(utf8.encode('nội dung'), sig));
/// } finally {
///   await card.close();
/// }
/// ```
class PqcCard {
  /// AID của applet PQC trong firmware S-USB Pro ("BMCPQC", bản 1).
  static const String appletAid = 'F0424D4350514301';

  final ApduTransport transport;

  /// Nhận lời nhắc chạm cảm biến của [signWithFingerprint].
  final FingerprintPromptCallback? onFingerprint;

  int _version = 0;
  int _supportedMask = 0;
  MlDsaParameterSet? _parameterSet;
  MlDsaPublicKey? _publicKey;
  Uint8List? _tr;
  bool _closed = false;
  bool _pinVerified = false;
  Uint8List? _rememberedPin;
  Future<void> _tail = Future.value();

  PqcCard._(this.transport, this.onFingerprint);

  /// Mở kết nối và chọn applet PQC.
  ///
  /// Không truyền [transport] thì thư viện tự chọn theo nền tảng, như
  /// `OpenPgpCard.connect`. Lỗi [CardStatus.appletNotSelected] nghĩa là thiết
  /// bị không có applet PQC (không phải S-USB Pro, hoặc firmware cũ).
  static Future<PqcCard> connect({
    ApduTransport? transport,
    CardTask task = CardTask.sign,
    String? prompt,
    String? readerHint,
    FingerprintPromptCallback? onFingerprint,
  }) async {
    final t = transport ??
        await CardTransports.open(
            task: task, prompt: prompt, readerHint: readerHint);
    final card = PqcCard._(t, onFingerprint);
    try {
      await card._run(card._select);
    } catch (_) {
      await t.close();
      rethrow;
    }
    return card;
  }

  bool get isClosed => _closed;

  /// Bản giao thức của applet.
  int get version => _version;

  /// Bộ tham số của khoá trên thiết bị; `null` nếu chưa sinh khoá.
  MlDsaParameterSet? get parameterSet => _parameterSet;

  /// Các bộ tham số mà firmware này hỗ trợ.
  List<MlDsaParameterSet> get supportedParameterSets => [
        if (_supportedMask & 1 != 0) MlDsaParameterSet.mlDsa44,
        if (_supportedMask & 2 != 0) MlDsaParameterSet.mlDsa65,
        if (_supportedMask & 4 != 0) MlDsaParameterSet.mlDsa87,
      ];

  // ─── Vòng đời và tầng APDU ───────────────────────────────────────

  /// Đóng kết nối. Gọi nhiều lần an toàn.
  Future<void> close({String? message}) async {
    if (_closed) return;
    await _tail.catchError((_) {});
    if (_closed) return;
    _closed = true;
    Bytes.wipe(_rememberedPin);
    _rememberedPin = null;
    if (_pinVerified) {
      // SELECT lại huỷ trạng thái "đã xác thực PIN" trong firmware: đóng kết
      // nối không phải lúc nào cũng reset đầu đọc.
      try {
        await transport.transmit(Apdu.build(0x00, 0xA4, 0x04, 0x00,
            data: Bytes.fromHex(appletAid), le: 0));
      } catch (_) {}
      _pinVerified = false;
    }
    await transport.close(message: message);
  }

  Future<T> _run<T>(Future<T> Function() body) {
    const closed = PgpCardException(
        CardStatus.communicationError, 'Kết nối thiết bị đã đóng');
    if (_closed) return Future.error(closed);
    final done = Completer<T>();
    _tail = _tail.then((_) async {
      if (_closed) {
        done.completeError(closed);
        return;
      }
      try {
        done.complete(await body());
      } catch (e, st) {
        done.completeError(e, st);
      }
    });
    return done.future;
  }

  Future<ApduResponse> _transmit(Uint8List apdu) async {
    final Uint8List raw;
    try {
      raw = await transport.transmit(apdu);
    } on PgpCardException {
      rethrow;
    } catch (e) {
      throw PgpCardException(
          CardStatus.communicationError, 'Mất kết nối với thiết bị: $e');
    }
    return ApduResponse.parse(raw);
  }

  /// Gửi một APDU và gom câu trả lời dài (`61xx` + GET RESPONSE).
  Future<ApduResponse> _send(Uint8List apdu) async {
    var resp = await _transmit(apdu);
    if (resp.sw1 != 0x61) return resp;
    final out = BytesBuilder(copy: false)..add(resp.data);
    var guard = 0;
    while (resp.sw1 == 0x61) {
      if (++guard > 128) {
        throw const PgpCardException(CardStatus.communicationError,
            'Thiết bị trả GET RESPONSE không dứt');
      }
      resp = await _transmit(Apdu.build(0x00, 0xC0, 0x00, 0x00, le: resp.sw2));
      out.add(resp.data);
    }
    return ApduResponse(out.toBytes(), resp.sw);
  }

  /// Gửi một APDU thô tới applet PQC (vẫn được tuần tự hoá); `61xx` đã được
  /// gom sẵn. Dành cho lệnh mà lớp này không bọc.
  Future<ApduResponse> sendApdu(Uint8List apdu) => _run(() => _send(apdu));

  static PgpCardException _error(int sw, String operation) => switch (sw) {
        0x6A82 || 0x6999 => PgpCardException(CardStatus.appletNotSelected,
            '$operation: thiết bị không có applet PQC (firmware chưa hỗ trợ ML-DSA)',
            sw: sw),
        0x6985 => PgpCardException(CardStatus.operationNotSupported,
            '$operation: thiết bị chưa có khoá ML-DSA', sw: sw),
        0x6F00 => PgpCardException(CardStatus.unknownError,
            '$operation: lỗi nội bộ của thiết bị (SW=6F00)', sw: sw),
        _ => PgpCardException.fromSw(sw, operation),
      };

  Future<void> _select() async {
    final resp = await _send(Apdu.build(0x00, 0xA4, 0x04, 0x00,
        data: Bytes.fromHex(appletAid), le: 0));
    // Firmware không có applet PQC chuyển SELECT xuống thẻ, thẻ trả 6A82.
    if (!resp.isOk) throw _error(resp.sw, 'SELECT applet PQC');
    if (resp.data.length < 3) {
      throw const PgpCardException(CardStatus.appletNotSelected,
          'SELECT applet PQC: câu trả lời không đúng định dạng');
    }
    _version = resp.data[0];
    _supportedMask = resp.data[1];
    final p = MlDsaParameterSet.fromId(resp.data[2]);
    if (p != _parameterSet) {
      _publicKey = null;
      _tr = null;
    }
    _parameterSet = p;
    _pinVerified = false; // SELECT huỷ mọi trạng thái PIN trong firmware
  }

  // ─── Đọc trạng thái và khoá công khai ────────────────────────────

  /// Đọc trạng thái: thuật toán, chính sách, số lượt còn lại, bộ đếm chữ ký.
  Future<PqcStatus> readStatus() => _run(_status);

  Future<PqcStatus> _status() async {
    final resp = await _send(Apdu.build(0x80, 0x10, 0x00, 0x00, le: 0));
    if (!resp.isOk) throw _error(resp.sw, 'Đọc trạng thái');
    final st = PqcStatus.parse(resp.data);
    if (st.parameterSet != _parameterSet) {
      // Khoá vừa được sinh lại hoặc xoá bởi ứng dụng khác.
      _parameterSet = st.parameterSet;
      _publicKey = null;
      _tr = null;
    }
    return st;
  }

  /// Đọc khoá công khai ML-DSA (không cần PIN hay vân tay). Kết quả được nhớ
  /// trong phiên; [refresh] buộc đọc lại.
  Future<MlDsaPublicKey> getPublicKey({bool refresh = false}) =>
      _run(() => _getPublicKey(refresh: refresh));

  Future<MlDsaPublicKey> _getPublicKey({bool refresh = false}) async {
    final cached = _publicKey;
    if (cached != null && !refresh) return cached;
    final resp = await _send(Apdu.build(0x80, 0x48, 0x00, 0x00, le: 0));
    if (!resp.isOk) throw _error(resp.sw, 'Đọc khoá công khai');
    final p = resp.data.isEmpty ? null : MlDsaParameterSet.fromId(resp.data[0]);
    if (p == null || resp.data.length != 1 + p.publicKeyLength) {
      throw const PgpCardException(CardStatus.communicationError,
          'Khoá công khai ML-DSA trả về sai định dạng');
    }
    final key = MlDsaPublicKey(p, Uint8List.fromList(resp.data.sublist(1)));
    _parameterSet = p;
    _publicKey = key;
    _tr = key.hash;
    return key;
  }

  Future<Uint8List> _publicKeyHash() async {
    final cached = _tr;
    if (cached != null) return cached;
    final resp = await _send(Apdu.build(0x80, 0x48, 0x01, 0x00, le: 0));
    if (!resp.isOk) throw _error(resp.sw, 'Đọc mã băm khoá công khai');
    if (resp.data.length != 64) {
      throw const PgpCardException(CardStatus.communicationError,
          'Mã băm khoá công khai phải dài 64 byte');
    }
    return _tr = Uint8List.fromList(resp.data);
  }

  // ─── Ký ──────────────────────────────────────────────────────────

  /// Ký [message] bằng ML-DSA, mở khoá bằng PIN người dùng.
  ///
  /// Chữ ký là ML-DSA "thuần" theo FIPS 204 (không pre-hash), kiểm được bằng
  /// `ML-DSA.Verify(pk, message, signature, context)` của mọi thư viện FIPS
  /// 204. [message] dài bao nhiêu cũng được: thư viện tính đại diện thông điệp
  /// `mu` trên máy và chỉ gửi 64 byte xuống thiết bị. [context] tối đa 255
  /// byte, mặc định rỗng.
  ///
  /// Truyền [pin] ở đây, hoặc gọi [verifyPin] trước như với `OpenPgpCard`.
  /// PIN chỉ có hiệu lực cho đúng một chữ ký. Ở chế độ "chỉ vân tay" thiết bị
  /// từ chối PIN: dùng [signWithFingerprint].
  ///
  /// [verifyResult] (mặc định bật): đọc khoá công khai và kiểm chữ ký trước
  /// khi trả về.
  Future<Uint8List> sign(
    List<int> message, {
    String? pin,
    List<int> context = const [],
    bool verifyResult = true,
  }) =>
      _run(() => _sign(message, context, false, pin, verifyResult));

  /// Ký [message] bằng ML-DSA, mở khoá bằng vân tay trên cảm biến của S-USB
  /// Pro. Mỗi chữ ký một lần chạm; [onFingerprint] nhận
  /// [FingerprintStep.touchToSign] ngay trước khi thiết bị chờ ngón tay (tối
  /// đa khoảng 10 giây).
  ///
  /// Lỗi mang [PgpCardException.fingerprint]: `noMatch` (không khớp hoặc hết
  /// giờ, xem `retriesLeft`), `blocked` (hết lượt: ký bằng PIN qua [sign] ở
  /// chế độ "PIN hoặc vân tay", hoặc nhờ quản trị gỡ khoá), `notEnrolled`
  /// (chưa đăng ký ngón: [enrollFingerprint]).
  Future<Uint8List> signWithFingerprint(
    List<int> message, {
    List<int> context = const [],
    bool verifyResult = true,
  }) =>
      _run(() => _sign(message, context, true, null, verifyResult));

  /// Ký trên đại diện thông điệp `mu` (64 byte) đã tính sẵn, ví dụ bằng
  /// [MlDsa.messageRepresentative], mở khoá bằng PIN (như [sign]). Đây là hàm
  /// tương ứng với `signDigest` của khoá RSA/ECC. Không tự kiểm chữ ký.
  Future<Uint8List> signMu(Uint8List mu, {String? pin}) =>
      _run(() => _signMu(mu, false, pin));

  /// Như [signMu], nhưng mở khoá bằng vân tay (xem [signWithFingerprint]).
  Future<Uint8List> signMuWithFingerprint(Uint8List mu) =>
      _run(() => _signMu(mu, true, null));

  Future<Uint8List> _sign(List<int> message, List<int> context, bool finger,
      String? pin, bool verifyResult) async {
    if (context.length > 255) {
      throw const PgpCardException(CardStatus.invalidParameters,
          'context của ML-DSA tối đa 255 byte');
    }
    final key = verifyResult ? await _getPublicKey() : null;
    final tr = key?.hash ?? await _publicKeyHash();
    final mu = MlDsa.messageRepresentative(tr, message, context: context);
    final sig = await _signMu(mu, finger, pin);
    if (key != null &&
        !MlDsa.verifyMu(key.parameterSet, key.bytes, mu, sig)) {
      throw const PgpCardException(CardStatus.integrityError,
          'Chữ ký ML-DSA thiết bị trả về không kiểm được với khoá công khai');
    }
    return sig;
  }

  Future<Uint8List> _signMu(Uint8List mu, bool finger, String? pin) async {
    if (mu.length != 64) {
      throw const PgpCardException(
          CardStatus.invalidParameters, 'mu phải dài 64 byte');
    }
    final st = await _status();
    if (!st.hasKey) throw _error(0x6985, 'Ký ML-DSA');

    if (!finger) {
      if (st.mode == FingerprintMode.fingerOnly) {
        throw const PgpCardException(CardStatus.authError,
            'Ký ML-DSA: thiết bị đặt chế độ chỉ vân tay, không ký được bằng PIN');
      }
      if (pin != null) {
        await _verifyRef(0x81, _pinBytes(pin, min: 1, what: 'PIN'));
      } else if (_rememberedPin != null) {
        await _verifyRef(0x81, Uint8List.fromList(_rememberedPin!));
      } else if (!_pinVerified) {
        throw const PgpCardException(CardStatus.authError,
            'Ký ML-DSA: chưa xác thực PIN (PIN chỉ dùng được cho một chữ ký)',
            sw: 0x6982);
      }
    } else {
      if (st.mode == FingerprintMode.pinOnly) {
        throw const PgpCardException(CardStatus.authError,
            'Ký ML-DSA: thiết bị đặt chế độ chỉ PIN, không ký được bằng vân tay');
      }
      if (!st.isEnrolled) {
        throw const PgpCardException(CardStatus.authError,
            'Ký ML-DSA: chưa đăng ký ngón tay trên thiết bị',
            fingerprint: FingerprintFailure.notEnrolled);
      }
      if (st.fingerprintTriesLeft == 0) throw _fingerBlocked(st.mode, null);
      onFingerprint?.call(const FingerprintPrompt(FingerprintStep.touchToSign));
    }

    final resp = await _send(Apdu.build(0x80, 0x2A, 0x00, 0x00, data: mu, le: 0));
    _pinVerified = false; // PIN (nếu có) đã bị tiêu ở lệnh ký này
    if (!resp.isOk) {
      throw finger
          ? await _fingerError(resp.sw, st.mode)
          : _error(resp.sw, 'Ký ML-DSA');
    }
    final expected = st.parameterSet!.signatureLength;
    if (resp.data.length != expected) {
      throw PgpCardException(CardStatus.communicationError,
          'Chữ ký ML-DSA dài ${resp.data.length} byte, mong đợi $expected');
    }
    return resp.data;
  }

  static PgpCardException _fingerBlocked(FingerprintMode mode, int? sw) =>
      PgpCardException(
          CardStatus.authError,
          mode == FingerprintMode.fingerOnly
              ? 'Vân tay đã bị khoá do sai quá số lần; nhờ quản trị gỡ khoá'
              : 'Vân tay đã bị khoá do sai quá số lần; ký bằng PIN',
          sw: sw,
          retriesLeft: 0,
          fingerprint: FingerprintFailure.blocked);

  Future<PgpCardException> _fingerError(int sw, FingerprintMode mode) async {
    if ((sw & 0xFFF0) == 0x63C0) {
      final left = sw & 0x0F;
      return PgpCardException(CardStatus.authError,
          'Vân tay không khớp, còn $left lần thử',
          sw: sw, retriesLeft: left, fingerprint: FingerprintFailure.noMatch);
    }
    switch (sw) {
      case 0x6F05:
        // Hết giờ chờ vẫn bị trừ một lượt: đọc lại số lượt còn.
        int? left;
        try {
          left = (await _status()).fingerprintTriesLeft;
        } catch (_) {}
        return PgpCardException(CardStatus.authError,
            'Hết giờ chờ chạm cảm biến${left == null ? '' : ', còn $left lần thử'}',
            sw: sw, retriesLeft: left, fingerprint: FingerprintFailure.noMatch);
      case 0x6983:
      case 0x6982:
        return _fingerBlocked(mode, sw);
      case 0x6985:
        return PgpCardException(CardStatus.authError,
            'Ký ML-DSA: chưa đăng ký ngón tay trên thiết bị',
            sw: sw, fingerprint: FingerprintFailure.notEnrolled);
      case 0x6F00:
        return PgpCardException(CardStatus.unknownError,
            'Ký ML-DSA: cảm biến vân tay đang bận hoặc lỗi nội bộ (SW=6F00)',
            sw: sw, fingerprint: FingerprintFailure.sensorError);
    }
    return _error(sw, 'Ký ML-DSA');
  }

  // ─── PIN ─────────────────────────────────────────────────────────

  /// Xác thực PIN người dùng (PW1) cho **một** chữ ký kế tiếp ([sign],
  /// [signMu] không truyền `pin`).
  ///
  /// [remember] = `true` giữ PIN trong bộ nhớ của kết nối này để tự xác thực
  /// lại trước mỗi chữ ký; PIN được xoá khi [close].
  Future<void> verifyPin(String pin, {bool remember = false}) => _run(() async {
        final bytes = _pinBytes(pin, min: 1, what: 'PIN');
        final keep = remember ? Uint8List.fromList(bytes) : null;
        try {
          await _verifyRef(0x81, bytes);
        } catch (_) {
          Bytes.wipe(keep);
          rethrow;
        }
        if (keep != null) {
          Bytes.wipe(_rememberedPin);
          _rememberedPin = keep;
        }
      });

  /// Số lượt thử còn lại của PIN người dùng và PIN quản trị. Applet PQC không
  /// có mã reset (`resetCodeRetries` = 0); PIN luôn chỉ dùng cho một chữ ký.
  Future<PinStatus> readPinStatus() => _run(() async {
        final st = await _status();
        return PinStatus(
          singleUseForSigning: true,
          userRetries: st.pinTriesLeft,
          resetCodeRetries: 0,
          adminRetries: st.adminPinTriesLeft,
        );
      });

  /// Đổi PIN người dùng (6–32 byte). Sai [oldPin] mất một lượt thử.
  Future<void> changePin(String oldPin, String newPin) =>
      _changeReference(0x81, oldPin, newPin, min: 6, what: 'Đổi PIN');

  /// Đổi PIN quản trị (8–32 byte).
  Future<void> changeAdminPin(String oldAdminPin, String newAdminPin) =>
      _changeReference(0x83, oldAdminPin, newAdminPin,
          min: 8, what: 'Đổi PIN quản trị');

  /// Đặt lại PIN người dùng (mở khoá PIN đã bị khoá) bằng PIN quản trị.
  Future<void> resetPinWithAdminPin(
          {required String adminPin, required String newPin}) =>
      _run(() async {
        final np = _pinBytes(newPin, min: 6, what: 'PIN mới');
        try {
          await _withPin(0x83, adminPin, () async {
            final r =
                await _transmit(Apdu.build(0x00, 0x2C, 0x02, 0x81, data: np));
            if (!r.isOk) throw _error(r.sw, 'Đặt lại PIN');
          });
        } finally {
          Bytes.wipe(np);
        }
        _forgetPin();
      });

  Future<void> _changeReference(int ref, String oldPin, String newPin,
          {required int min, required String what}) =>
      _run(() async {
        final op = _pinBytes(oldPin, min: 1, what: 'PIN cũ');
        Uint8List? np;
        try {
          np = _pinBytes(newPin, min: min, what: 'PIN mới');
          final r = await _transmit(Apdu.build(0x00, 0x24, 0x00, ref,
              data: Bytes.concat([
                [op.length],
                op,
                np
              ])));
          if (!r.isOk) throw _error(r.sw, what);
        } finally {
          Bytes.wipe(op);
          Bytes.wipe(np);
        }
        if (ref == 0x81) _forgetPin();
      });

  void _forgetPin() {
    Bytes.wipe(_rememberedPin);
    _rememberedPin = null;
  }

  /// Kiểm độ dài trước khi gửi: PIN sai độ dài vẫn bị trừ một lượt.
  static Uint8List _pinBytes(String pin,
      {required int min, required String what}) {
    final b = Uint8List.fromList(utf8.encode(pin));
    if (b.length < min || b.length > 32) {
      Bytes.wipe(b);
      throw PgpCardException(
          CardStatus.invalidParameters, '$what phải dài $min–32 byte');
    }
    return b;
  }

  /// VERIFY rồi xoá [pin] khỏi bộ nhớ.
  Future<void> _verifyRef(int ref, Uint8List pin) async {
    try {
      final v = await _transmit(Apdu.build(0x00, 0x20, 0x00, ref, data: pin));
      if (ref == 0x81) _pinVerified = v.isOk;
      if (!v.isOk) {
        throw _error(v.sw,
            ref == 0x83 ? 'Xác thực PIN quản trị ML-DSA' : 'Xác thực PIN ML-DSA');
      }
    } finally {
      Bytes.wipe(pin);
    }
  }

  /// Chạy [body] với quyền của PIN [ref] (0x82 quản lý ngón, 0x83 quản trị),
  /// rồi SELECT lại để firmware bỏ quyền đó ngay: nếu không nó giữ tới khi
  /// applet bị bỏ chọn.
  Future<T> _withPin<T>(int ref, String pin, Future<T> Function() body) async {
    await _verifyRef(
        ref, _pinBytes(pin, min: 1, what: ref == 0x83 ? 'PIN quản trị' : 'PIN'));
    try {
      return await body();
    } finally {
      try {
        await _select();
      } catch (_) {}
    }
  }

  // ─── Vân tay ─────────────────────────────────────────────────────

  /// Đăng ký (hoặc đăng ký lại) ngón tay dùng để ký, cần PIN người dùng.
  /// Applet PQC giữ một ngón, tách khỏi ngón của FIDO2 và của applet OpenPGP.
  ///
  /// Người dùng chạm cảm biến **5 lần**: 4 lần lấy mẫu rồi 1 lần xác nhận.
  /// Firmware làm cả 5 lần trong một lệnh nên [onFingerprint] chỉ được gọi
  /// một lần lúc bắt đầu ([FingerprintStep.touchSample], mẫu 1/4); giao diện
  /// nên nhắc người dùng nhấc và đặt lại ngón theo đèn của thiết bị cho tới
  /// khi hàm trả về. Ngón cũ bị xoá ngay khi bắt đầu.
  Future<PqcStatus> enrollFingerprint({required String pin}) => _run(() async {
        await _withPin(0x82, pin, () async {
          onFingerprint?.call(const FingerprintPrompt(
              FingerprintStep.touchSample,
              sample: 1,
              samples: 4));
          final r = await _send(Apdu.build(0x80, 0xE1, 0x00, 0x00));
          if (r.isOk) return;
          // Firmware mới gửi kèm 3 byte chẩn đoán (docs/PROTOCOL.md của
          // s_usb_pro_pqc).
          final stop = FingerprintEnrollStop.parse(r.data);
          throw PgpCardException(
              r.sw == 0x6F00
                  ? CardStatus.unknownError
                  : CardStatus.communicationError,
              switch (r.sw) {
                    0x6A80 =>
                      'Đăng ký vân tay: lần chạm xác nhận không khớp ngón vừa lấy mẫu',
                    0x6F05 => 'Đăng ký vân tay: hết giờ chờ chạm cảm biến',
                    0x6F00 => 'Đăng ký vân tay: cảm biến đang bận hoặc không có',
                    _ => 'Đăng ký vân tay: cảm biến không đọc được ngón '
                        '(SW=${swHex(r.sw)})',
                  } +
                  (stop == null ? '' : _enrollStopText(stop)),
              sw: r.sw,
              fingerprint: r.sw == 0x6F00
                  ? FingerprintFailure.noSensor
                  : FingerprintFailure.sensorError,
              // 6A80 chỉ có ở lần chạm xác nhận, kể cả firmware cũ.
              enrollStop: stop ??
                  (r.sw == 0x6A80
                      ? const FingerprintEnrollStop(
                          FingerprintEnrollStage.confirm)
                      : null));
        });
        return _status();
      });

  /// Phần thông báo của [stop]. Giữ nguyên câu chữ: có ứng dụng đang tách bước
  /// dừng từ đây, từ trước khi có [PgpCardException.enrollStop].
  static String _enrollStopText(FingerprintEnrollStop stop) {
    final at = switch (stop.stage) {
      FingerprintEnrollStage.captureSample =>
        'chờ chạm lấy mẫu lần ${stop.sample}',
      FingerprintEnrollStage.convertSample => 'tạo mẫu lần ${stop.sample}',
      FingerprintEnrollStage.mergeSamples => 'ghép mẫu',
      FingerprintEnrollStage.storeTemplate => 'lưu mẫu',
      FingerprintEnrollStage.confirm => 'chạm xác nhận',
      FingerprintEnrollStage.unknown =>
        'bước 0x${stop.rawStep!.toRadixString(16)}',
    };
    return ' [dừng ở: $at; mã cảm biến 0x'
        '${stop.sensorCode!.toRadixString(16).padLeft(2, '0')}'
        '${stop.hostCancelled ? '; host huỷ' : ''}]';
  }

  /// Xoá ngón tay đã đăng ký, cần PIN người dùng.
  Future<PqcStatus> deleteFingerprint({required String pin}) =>
      _deleteFinger(0x82, pin);

  /// Quản trị xoá ngón tay (applet PQC chỉ có một ngón).
  Future<PqcStatus> deleteAllFingerprints({required String adminPin}) =>
      _deleteFinger(0x83, adminPin);

  Future<PqcStatus> _deleteFinger(int ref, String pin) => _run(() async {
        await _withPin(ref, pin, () async {
          final r = await _send(Apdu.build(0x80, 0xE3, 0x00, 0x00));
          if (!r.isOk) throw _error(r.sw, 'Xoá vân tay');
        });
        return _status();
      });

  /// Quản trị đặt chế độ mở khoá ký ([mode]) và số lượt thử vân tay
  /// ([maxTries], 1–15). Đồng thời gỡ khoá vân tay đã hết lượt.
  Future<PqcStatus> setFingerprintPolicy(FingerprintMode mode,
          {required String adminPin, int maxTries = 5}) =>
      _run(() async {
        if (maxTries < 1 || maxTries > 15) {
          throw const PgpCardException(CardStatus.invalidParameters,
              'Số lượt thử vân tay phải từ 1 đến 15');
        }
        await _withPin(0x83, adminPin, () async {
          final r = await _send(Apdu.build(0x80, 0xDA, 0x00, 0x10,
              data: [mode.byte, maxTries]));
          if (!r.isOk) throw _error(r.sw, 'Đặt chế độ vân tay');
        });
        return _status();
      });

  // ─── Chứng thư ───────────────────────────────────────────────────

  /// Chứng thư lớn nhất firmware nhận (byte).
  static const maxCertificateLength = 12288;

  /// Đọc chứng thư X.509 (DER) của khoá ML-DSA lưu trong firmware, không cần
  /// PIN. `null` nếu chưa nạp chứng thư. Firmware chỉ giữ chứng thư của khoá
  /// hiện tại: sinh khoá mới hoặc reset applet thì chứng thư cũ mất.
  ///
  /// Firmware trước bản có lệnh này ném [CardStatus.operationNotSupported].
  Future<Uint8List?> readCertificate() => _run(_readCertificate);

  Future<Uint8List?> _readCertificate() async {
    final r = await _send(Apdu.build(0x80, 0xCA, 0x00, 0x00, le: 0));
    if (r.sw == 0x6A88) return null;
    if (r.sw == 0x6D00) {
      throw const PgpCardException(CardStatus.operationNotSupported,
          'Firmware này chưa có lệnh đọc chứng thư ML-DSA');
    }
    if (!r.isOk) throw _error(r.sw, 'Đọc chứng thư');
    return r.data;
  }

  /// Nạp chứng thư X.509 ([certificate], DER) của khoá ML-DSA vào firmware,
  /// cần PIN quản trị. Chứng thư phải mang đúng khoá công khai của thiết bị
  /// (kiểm ở đây trước khi gửi, và firmware kiểm lại). Chứng thư cũ bị thay.
  ///
  /// Việc cấp phát thường làm bằng `bmc_card_issuer`; hàm này dành cho ứng
  /// dụng tự nạp chứng thư do CA trả về.
  Future<void> writeCertificate(Uint8List certificate,
          {required String adminPin}) =>
      _run(() async {
        if (certificate.isEmpty || certificate.length > maxCertificateLength) {
          throw const PgpCardException(CardStatus.invalidParameters,
              'Chứng thư phải từ 1 đến $maxCertificateLength byte');
        }
        final MlDsaPublicKey? certKey;
        try {
          certKey = X509Certificate(certificate).mlDsaPublicKey;
        } on FormatException catch (e) {
          throw PgpCardException(CardStatus.invalidParameters,
              'Chứng thư không đọc được: ${e.message}');
        }
        final deviceKey = await _getPublicKey();
        if (certKey == null || certKey.keyIdHex != deviceKey.keyIdHex) {
          throw const PgpCardException(CardStatus.invalidParameters,
              'Chứng thư không phải của khoá ML-DSA đang nằm trong thiết bị');
        }
        await _withPin(0x83, adminPin, () async {
          for (var off = 0; off < certificate.length; off += 255) {
            final end = off + 255 < certificate.length
                ? off + 255
                : certificate.length;
            final last = end == certificate.length;
            final r = await _send(Apdu.build(last ? 0x80 : 0x90, 0xD8, 0x00, 0x00,
                data: certificate.sublist(off, end)));
            if (!r.isOk) throw _certWriteError(r.sw);
          }
        });
      });

  /// Xoá chứng thư khỏi firmware, cần PIN quản trị. Khoá không bị đụng tới.
  Future<void> deleteCertificate({required String adminPin}) => _run(() async {
        await _withPin(0x83, adminPin, () async {
          final r = await _send(Apdu.build(0x80, 0xD8, 0x00, 0x00));
          if (!r.isOk) throw _certWriteError(r.sw);
        });
      });

  static PgpCardException _certWriteError(int sw) => switch (sw) {
        0x6D00 => const PgpCardException(CardStatus.operationNotSupported,
            'Firmware này chưa có lệnh lưu chứng thư ML-DSA'),
        0x6A80 => const PgpCardException(CardStatus.invalidParameters,
            'Firmware từ chối: chứng thư không chứa khoá công khai của thiết bị'),
        0x6700 => const PgpCardException(CardStatus.invalidParameters,
            'Chứng thư dài quá mức firmware nhận'),
        _ => _error(sw, 'Nạp chứng thư'),
      };
}
