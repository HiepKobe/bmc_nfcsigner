import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import '../../models/card_status.dart';
import '../card_prompt.dart';
import 'apdu.dart';
import 'bytes.dart';
import 'card_key.dart';
import 'fingerprint.dart';
import 'key_wrap.dart';
import 'tlv.dart';
import 'transport_factory.dart';

/// PIN người dùng (PW1) của thẻ OpenPGP có hai "chế độ" xác thực riêng.
enum PinScope {
  /// 0x81 — chỉ mở khoá ký.
  signing,

  /// 0x82 — mở khoá giải mã/unwrap và xác thực.
  decryptAndAuth,

  /// Cả hai. Hai lệnh VERIFY dùng cùng một bộ đếm PW1.
  all,
}

/// Trạng thái PIN đọc từ DO C4.
class PinStatus {
  /// `true` nếu PW1 chỉ có hiệu lực cho đúng một chữ ký (byte 0 của C4 = 00).
  final bool singleUseForSigning;
  final int userRetries;
  final int resetCodeRetries;
  final int adminRetries;

  const PinStatus({
    required this.singleUseForSigning,
    required this.userRetries,
    required this.resetCodeRetries,
    required this.adminRetries,
  });

  factory PinStatus.parse(Uint8List c4) {
    if (c4.length < 7) throw const FormatException('DO C4 quá ngắn');
    return PinStatus(
      singleUseForSigning: c4[0] == 0x00,
      userRetries: c4[4],
      resetCodeRetries: c4[5],
      adminRetries: c4[6],
    );
  }

  @override
  String toString() => 'PinStatus(user=$userRetries, reset=$resetCodeRetries, '
      'admin=$adminRetries, singleUse=$singleUseForSigning)';
}

/// Thông tin thẻ đọc được ngay sau SELECT (DO 6E — Application Related Data).
class CardInfo {
  final Uint8List aid;
  final Map<CardKeySlot, CardAlgorithm> algorithms;

  /// Vân tay OpenPGP (20 byte) do đơn vị phát hành ghi; toàn 0 nếu chưa ghi.
  final Map<CardKeySlot, Uint8List> fingerprints;
  final PinStatus pinStatus;

  /// Số byte tối đa GET CHALLENGE trả về (0 nếu thẻ không hỗ trợ).
  final int maxChallengeLength;

  const CardInfo({
    required this.aid,
    required this.algorithms,
    required this.fingerprints,
    required this.pinStatus,
    required this.maxChallengeLength,
  });

  /// Phiên bản đặc tả, ví dụ `3.4`.
  String get specVersion =>
      aid.length >= 8 ? '${aid[6]}.${aid[7]}' : '?';

  /// Mã nhà sản xuất (2 byte) trong AID.
  int get manufacturer => aid.length >= 10 ? Bytes.readU16(aid, 8) : 0;

  /// Số sê-ri thẻ (4 byte, hex) — định danh ổn định của tấm thẻ.
  String get serial =>
      aid.length >= 14 ? Bytes.hex(aid.sublist(10, 14)).toUpperCase() : '';

  CardAlgorithm algorithmOf(CardKeySlot slot) =>
      algorithms[slot] ?? UnknownAlgorithm(Uint8List(0));

  @override
  String toString() => 'CardInfo(OpenPGP $specVersion, serial=$serial, '
      'sig=${algorithms[CardKeySlot.signature]}, '
      'dec=${algorithms[CardKeySlot.decryption]}, '
      'aut=${algorithms[CardKeySlot.authentication]}, $pinStatus)';
}

/// Một kết nối tới applet OpenPGP trên thẻ (S-USB Pro, BCard, thẻ OpenPGP
/// chuẩn khác) — tự nhận diện RSA hay ECC ở từng khe khoá.
///
/// ```dart
/// final card = await OpenPgpCard.connect(task: CardTask.sign);
/// try {
///   await card.verifyPin(pin);
///   final sig = await card.sign(utf8.encode('xin chào'));
///   final dek = await card.unwrapKey(blob, context: 'myapp/files');
/// } finally {
///   await card.close();
/// }
/// ```
///
/// Mọi lệnh được tuần tự hoá: gọi song song từ nhiều nơi vẫn an toàn, chúng
/// chỉ xếp hàng. Kết nối giữ trạng thái **đã xác thực PIN**, nên phải [close]
/// khi xong; nó cũng tự đóng sau [idleTimeout] không hoạt động.
class OpenPgpCard {
  /// AID của applet OpenPGP (RID D276000124 + PIX 01).
  static const String defaultAid = 'D27600012401';

  /// Applet OpenPGP của BMC có ký bằng vân tay (S-USB Pro, `smartpgp_fp`).
  ///
  /// Nằm cạnh applet OpenPGP thường trên cùng thẻ: [defaultAid] vẫn chọn
  /// applet cũ, AID này chọn applet mới (chọn theo phần đầu `F0 'BMCPG'`).
  static const String bmcFingerprintAid = 'F0424D435047';

  final ApduTransport transport;
  final Duration idleTimeout;

  /// Nhận lời nhắc chạm cảm biến (xem [FingerprintStep]).
  final FingerprintPromptCallback? onFingerprint;

  /// Kết nối tới [bmcFingerprintAid]: chỉ khi đó mới đọc DO 0111, để applet
  /// OpenPGP thường nhận đúng chuỗi lệnh như trước.
  bool _fingerprintAidSelected = false;
  FingerprintStatus? _fingerprint;

  late CardInfo _info;
  final Map<CardKeySlot, CardPublicKey> _publicKeys = {};

  Uint8List? _rememberedPin;
  bool _signingVerified = false;
  bool _otherVerified = false;
  bool _closed = false;
  Timer? _idleTimer;
  Future<void> _tail = Future.value();

  OpenPgpCard._(this.transport, this.idleTimeout, this.onFingerprint);

  /// Mở kết nối, chọn applet và đọc thông tin thẻ.
  ///
  /// Không truyền [transport] thì thư viện tự chọn theo nền tảng: PC/SC trên
  /// Windows/Linux, đầu đọc USB hoặc NFC trên Android/iOS, CryptoTokenKit
  /// trên macOS. [task] cho lời nhắc chạm thẻ biết việc đang làm: Android phát
  /// nó qua [CardPrompt.events], iOS dùng nó để chọn câu trên sheet NFC (hoặc
  /// dùng [prompt] nếu có). [readerHint] chọn đầu đọc PC/SC theo chuỗi con
  /// của tên (Windows/Linux).
  ///
  /// Với applet có vân tay ([bmcFingerprintAid]): [onFingerprint] nhận lời
  /// nhắc chạm cảm biến của [signWithFingerprint] và [enrollFingerprint].
  static Future<OpenPgpCard> connect({
    ApduTransport? transport,
    String aid = defaultAid,
    CardTask task = CardTask.unknown,
    String? prompt,
    String? readerHint,
    Duration idleTimeout = const Duration(minutes: 5),
    FingerprintPromptCallback? onFingerprint,
  }) async {
    final t = transport ??
        await CardTransports.open(
            task: task, prompt: prompt, readerHint: readerHint);
    final card = OpenPgpCard._(t, idleTimeout, onFingerprint)
      .._fingerprintAidSelected =
          aid.toUpperCase().startsWith(bmcFingerprintAid);
    try {
      await card._run(() => card._select(Bytes.fromHex(aid)));
    } catch (_) {
      await t.close();
      rethrow;
    }
    return card;
  }

  CardInfo get info => _info;
  bool get isClosed => _closed;

  /// Trạng thái vân tay đọc lúc kết nối tới [bmcFingerprintAid] (cập nhật sau
  /// mỗi thao tác vân tay); `null` với applet OpenPGP thường.
  FingerprintStatus? get fingerprintStatus => _fingerprint;

  // ─── Vòng đời ────────────────────────────────────────────────────

  /// Đóng kết nối và quên PIN đã nhớ. Gọi nhiều lần an toàn.
  Future<void> close({String? message}) async {
    if (_closed) return;
    _idleTimer?.cancel();
    // Chờ lệnh đang chạy xong rồi mới dọn, để không chen APDU vào giữa chừng.
    await _tail.catchError((_) {});
    if (_closed) return;
    _closed = true;
    Bytes.wipe(_rememberedPin);
    _rememberedPin = null;
    // VERIFY P1=FF (OpenPGP 3.4 §7.2.2) huỷ trạng thái "đã xác thực PIN" ngay
    // trên thẻ. Đóng kết nối không phải lúc nào cũng reset thẻ (TKSmartCard,
    // PC/SC chế độ chia sẻ), và khi đó ứng dụng mở thẻ kế tiếp thừa hưởng
    // luôn PIN của ta.
    if (_signingVerified || _otherVerified) {
      for (final ref in const [0x81, 0x82]) {
        try {
          await transport.transmit(Apdu.build(0x00, 0x20, 0xFF, ref));
        } catch (_) {
          // Thẻ đã rút thì trạng thái cũng đã mất cùng nguồn điện.
        }
      }
    }
    _signingVerified = false;
    _otherVerified = false;
    await transport.close(message: message);
  }

  Future<T> _run<T>(Future<T> Function() body) {
    if (_closed) {
      return Future.error(const PgpCardException(
          CardStatus.communicationError, 'Kết nối thẻ đã đóng'));
    }
    final done = Completer<T>();
    _tail = _tail.then((_) async {
      if (_closed) {
        done.completeError(const PgpCardException(
            CardStatus.communicationError, 'Kết nối thẻ đã đóng'));
        return;
      }
      _idleTimer?.cancel();
      try {
        done.complete(await body());
      } catch (e, st) {
        done.completeError(e, st);
      } finally {
        if (!_closed) {
          _idleTimer = Timer(idleTimeout, () => close());
        }
      }
    });
    return done.future;
  }

  // ─── Tầng APDU ───────────────────────────────────────────────────

  Future<ApduResponse> _transmit(Uint8List apdu) async {
    final Uint8List raw;
    try {
      raw = await transport.transmit(apdu);
    } on PgpCardException {
      rethrow;
    } catch (e) {
      throw PgpCardException(
          CardStatus.communicationError, 'Mất kết nối với thẻ: $e');
    }
    return ApduResponse.parse(raw);
  }

  /// Gửi một APDU, tự gom `61xx` (GET RESPONSE) và sửa `6Cxx` (sai Le).
  Future<ApduResponse> _send(Uint8List apdu) async {
    var resp = await _transmit(apdu);
    if (resp.sw1 == 0x6C) {
      final fixed = Uint8List.fromList(apdu);
      fixed[fixed.length - 1] = resp.sw2;
      resp = await _transmit(fixed);
    }
    if (resp.sw1 != 0x61) return resp;

    final out = BytesBuilder(copy: false)..add(resp.data);
    var guard = 0;
    while (resp.sw1 == 0x61) {
      if (++guard > 64) {
        throw const PgpCardException(CardStatus.communicationError,
            'Thẻ trả GET RESPONSE không dứt');
      }
      resp = await _transmit(Apdu.build(0x00, 0xC0, 0x00, 0x00, le: resp.sw2));
      out.add(resp.data);
    }
    return ApduResponse(out.toBytes(), resp.sw);
  }

  /// Gửi lệnh có dữ liệu dài bằng command chaining (CLA |= 0x10).
  ///
  /// Dùng chaining thay vì extended length: mọi đường truyền (NFC, CCID, tunnel
  /// của S-USB) đều chuyển được APDU ngắn, còn extended length thì không.
  Future<ApduResponse> _sendData(int ins, int p1, int p2, List<int> data,
      {bool expectData = true}) async {
    const chunk = 255;
    var off = 0;
    while (data.length - off > chunk) {
      final resp = await _transmit(Apdu.build(0x10, ins, p1, p2,
          data: data.sublist(off, off + chunk)));
      if (!resp.isOk) return resp;
      off += chunk;
    }
    return _send(Apdu.build(0x00, ins, p1, p2,
        data: data.sublist(off), le: expectData ? 0 : null));
  }

  Future<Uint8List> _expectOk(Future<ApduResponse> f, String operation) async {
    final resp = await f;
    if (!resp.isOk) throw PgpCardException.fromSw(resp.sw, operation);
    return resp.data;
  }

  /// Gửi một APDU thô qua kết nối này (vẫn được tuần tự hoá).
  ///
  /// Dành cho lệnh mà thư viện chưa bọc. Trả nguyên phản hồi, kể cả khi SW
  /// không phải 9000; `61xx` đã được gom sẵn.
  Future<ApduResponse> sendApdu(Uint8List apdu) => _run(() => _send(apdu));

  // ─── Chọn applet & đọc thông tin ─────────────────────────────────

  Future<void> _select(Uint8List aid) async {
    await _expectOk(_send(Apdu.build(0x00, 0xA4, 0x04, 0x00, data: aid)),
        'SELECT OpenPGP');
    await _readInfo();
  }

  Future<void> _readInfo() async {
    final data = await _expectOk(
        _send(Apdu.build(0x00, 0xCA, 0x00, 0x6E, le: 0)), 'GET DATA 6E');
    final top = Tlv.parseAll(data);

    Uint8List need(int tag) {
      final t = Tlv.findIn(top, tag);
      if (t == null) {
        throw PgpCardException(CardStatus.unsupportedCard,
            'Thẻ thiếu DO ${tag.toRadixString(16).toUpperCase()}');
      }
      return t.value;
    }

    final algorithms = <CardKeySlot, CardAlgorithm>{};
    final fingerprints = <CardKeySlot, Uint8List>{};
    final fps = Tlv.findIn(top, 0xC5)?.value;
    for (final slot in CardKeySlot.values) {
      final attr = Tlv.findIn(top, slot.attributesTag)?.value;
      algorithms[slot] = CardAlgorithm.parse(attr ?? Uint8List(0));
      if (fps != null && fps.length >= 60) {
        final i = slot.fingerprintIndex * 20;
        fingerprints[slot] = Uint8List.fromList(fps.sublist(i, i + 20));
      }
    }

    final caps = Tlv.findIn(top, 0xC0)?.value;
    final maxChallenge = (caps != null && caps.length >= 4 && caps[0] & 0x40 != 0)
        ? Bytes.readU16(caps, 2)
        : 0;

    _info = CardInfo(
      aid: Uint8List.fromList(need(0x4F)),
      algorithms: algorithms,
      fingerprints: fingerprints,
      pinStatus: PinStatus.parse(need(0xC4)),
      maxChallengeLength: maxChallenge,
    );

    // KDF-DO (F9): khi bật, PIN phải được băm trước khi gửi. Thư viện chưa
    // cài phần đó, và gửi PIN thô tới thẻ bật KDF thì mỗi lần là một lần
    // trừ bộ đếm — nên dừng sớm với thông báo rõ ràng.
    if (caps != null && caps.isNotEmpty && caps[0] & 0x01 != 0) {
      final kdf = await _send(Apdu.build(0x00, 0xCA, 0x00, 0xF9, le: 0));
      if (kdf.isOk && kdf.data.length >= 3 && kdf.data[2] != 0x00) {
        throw const PgpCardException(CardStatus.operationNotSupported,
            'Thẻ đang bật KDF cho PIN (DO F9) — chưa được hỗ trợ');
      }
    }

    if (_fingerprintAidSelected) await _refreshFingerprint();
  }

  /// DO 0111 chỉ có trên applet BMC có vân tay; applet khác trả 6A88.
  Future<FingerprintStatus?> _refreshFingerprint() async {
    final resp = await _send(Apdu.build(0x00, 0xCA, 0x01, 0x11, le: 0));
    _fingerprint = (resp.isOk && resp.data.length >= 8)
        ? FingerprintStatus.parse(resp.data)
        : null;
    return _fingerprint;
  }

  /// Đọc lại trạng thái vân tay (không cần PIN); `null` nếu applet không có
  /// vân tay.
  Future<FingerprintStatus?> readFingerprintStatus() =>
      _run(_refreshFingerprint);

  /// Đọc lại trạng thái PIN (số lần thử còn lại) mà không cần PIN.
  Future<PinStatus> readPinStatus() => _run(() async {
        final data = await _expectOk(
            _send(Apdu.build(0x00, 0xCA, 0x00, 0xC4, le: 0)), 'GET DATA C4');
        // GET DATA của DO nguyên thuỷ trả giá trị thô; chỉ bóc TLV khi thẻ kèm
        // tag. Byte 0 của giá trị C4 là 00/01 nên không thể nhầm với tag C4.
        final tagged = data.isNotEmpty && data[0] == 0xC4;
        final c4 = tagged ? Tlv.parseAll(data).first.value : data;
        return PinStatus.parse(c4);
      });

  // ─── Chứng thư ───────────────────────────────────────────────────

  /// Đọc chứng thư X.509 (DER) của khe [slot] trong DO 7F21 — không cần PIN.
  /// Trả về `null` nếu khe chưa có chứng thư.
  ///
  /// Thẻ OpenPGP 3.x có một chứng thư cho mỗi khe (chọn bằng SELECT DATA).
  /// Thẻ cũ chỉ có một chứng thư (của khe xác thực): khi đó chỉ
  /// [CardKeySlot.authentication] đọc được, các khe khác trả `null`.
  Future<Uint8List?> readCertificate(CardKeySlot slot) => _run(() async {
        final sel = await _send(Apdu.build(0x00, 0xA5, slot.certificateOccurrence, 0x04,
            data: [0x60, 0x04, 0x5C, 0x02, 0x7F, 0x21]));
        if (!sel.isOk && slot != CardKeySlot.authentication) {
          if (sel.sw == 0x6D00 || sel.sw == 0x6E00 || sel.sw == 0x6A81) return null;
          throw PgpCardException.fromSw(sel.sw, 'SELECT DATA 7F21');
        }
        final resp = await _send(Apdu.build(0x00, 0xCA, 0x7F, 0x21, le: 0));
        if (resp.sw == 0x6A88 || (resp.isOk && resp.data.isEmpty)) return null;
        if (!resp.isOk) throw PgpCardException.fromSw(resp.sw, 'Đọc chứng thư');
        // Một số công cụ phát hành bọc chứng thư trong 7F21; DO chuẩn là DER trần.
        final d = resp.data;
        if (d.length > 2 && d[0] == 0x7F && d[1] == 0x21) {
          return Tlv.parseAll(d).single.value;
        }
        return d;
      });

  // ─── PIN ─────────────────────────────────────────────────────────

  /// Xác thực PIN người dùng (PW1).
  ///
  /// [remember] = `true` giữ PIN trong bộ nhớ của kết nối này để tự xác thực
  /// lại khi thẻ đặt "PIN chỉ dùng cho một chữ ký" (mặc định của smartpgp).
  /// PIN được xoá khi [close]. Không nhớ thì mỗi chữ ký trên thẻ như vậy cần
  /// gọi lại [verifyPin].
  Future<void> verifyPin(String pin,
      {PinScope scope = PinScope.all, bool remember = false}) {
    final bytes = Uint8List.fromList(utf8.encode(pin));
    return _run(() async {
      try {
        if (scope != PinScope.decryptAndAuth) await _verify(0x81, bytes);
        if (scope != PinScope.signing) await _verify(0x82, bytes);
        if (remember) {
          Bytes.wipe(_rememberedPin);
          _rememberedPin = Uint8List.fromList(bytes);
        }
      } finally {
        Bytes.wipe(bytes);
      }
    });
  }

  /// Đổi PIN người dùng (PW1, dùng cho cả 0x81 và 0x82). Sai [oldPin] mất một
  /// lượt thử. Trạng thái "đã xác thực" của kết nối này bị huỷ.
  Future<void> changePin(String oldPin, String newPin) =>
      _changeReference(0x81, oldPin, newPin, min: 6, what: 'Đổi PIN');

  /// Đổi PIN quản trị (PW3).
  Future<void> changeAdminPin(String oldAdminPin, String newAdminPin) =>
      _changeReference(0x83, oldAdminPin, newAdminPin, min: 8, what: 'Đổi PIN quản trị');

  /// Đặt lại PIN người dùng (mở khoá PIN đã bị khoá) bằng PIN quản trị.
  Future<void> resetPinWithAdminPin(
          {required String adminPin, required String newPin}) =>
      _run(() async {
        final np = _pinBytes(newPin, min: 6, what: 'PIN mới');
        try {
          await _asAdmin(adminPin, () async {
            final r = await _transmit(Apdu.build(0x00, 0x2C, 0x02, 0x81, data: np));
            if (!r.isOk) throw PgpCardException.fromSw(r.sw, 'Đặt lại PIN');
            return null;
          });
        } finally {
          Bytes.wipe(np);
        }
        _forgetPinState();
      });

  /// Đặt lại PIN người dùng bằng mã reset (Resetting Code, DO D3) nếu thẻ có.
  Future<void> resetPinWithResetCode(
          {required String resetCode, required String newPin}) =>
      _run(() async {
        final rc = _pinBytes(resetCode, min: 8, what: 'Mã reset');
        final np = _pinBytes(newPin, min: 6, what: 'PIN mới');
        try {
          final r = await _transmit(
              Apdu.build(0x00, 0x2C, 0x00, 0x81, data: Bytes.concat([rc, np])));
          if (!r.isOk) throw PgpCardException.fromSw(r.sw, 'Đặt lại PIN bằng mã reset');
        } finally {
          Bytes.wipe(rc);
          Bytes.wipe(np);
        }
        _forgetPinState();
      });

  Future<void> _changeReference(int ref, String oldPin, String newPin,
          {required int min, required String what}) =>
      _run(() async {
        final op = _pinBytes(oldPin, min: min, what: 'PIN cũ');
        final np = _pinBytes(newPin, min: min, what: 'PIN mới');
        try {
          final r = await _transmit(
              Apdu.build(0x00, 0x24, 0x00, ref, data: Bytes.concat([op, np])));
          if (!r.isOk) throw PgpCardException.fromSw(r.sw, what);
        } finally {
          Bytes.wipe(op);
          Bytes.wipe(np);
        }
        if (ref == 0x81) _forgetPinState();
      });

  /// Kiểm độ dài trước khi gửi: PIN sai độ dài vẫn bị thẻ trừ một lượt.
  Uint8List _pinBytes(String pin, {required int min, required String what}) {
    final b = Uint8List.fromList(utf8.encode(pin));
    if (b.length < min || b.length > 127) {
      Bytes.wipe(b);
      throw PgpCardException(
          CardStatus.invalidParameters, '$what phải dài $min–127 ký tự');
    }
    return b;
  }

  /// PIN đổi/đặt lại: trạng thái đã xác thực và PIN đã nhớ không còn đúng.
  void _forgetPinState() {
    _signingVerified = false;
    _otherVerified = false;
    Bytes.wipe(_rememberedPin);
    _rememberedPin = null;
  }

  Future<void> _verify(int ref, Uint8List pin) async {
    if (pin.length < 6 || pin.length > 127) {
      // Không gửi tới thẻ: PIN sai độ dài vẫn bị trừ một lần thử.
      throw const PgpCardException(
          CardStatus.invalidParameters, 'PIN phải dài 6–127 ký tự');
    }
    final resp = await _transmit(Apdu.build(0x00, 0x20, 0x00, ref, data: pin));
    if (!resp.isOk) {
      if (ref == 0x81) _signingVerified = false;
      if (ref == 0x82) _otherVerified = false;
      throw PgpCardException.fromSw(resp.sw, 'Xác thực PIN');
    }
    if (ref == 0x81) _signingVerified = true;
    if (ref == 0x82) _otherVerified = true;
  }

  Future<void> _ensureVerified(int ref) async {
    final ok = ref == 0x81 ? _signingVerified : _otherVerified;
    if (ok) return;
    final pin = _rememberedPin;
    if (pin == null) {
      throw PgpCardException(CardStatus.authError,
          ref == 0x81 ? 'Cần PIN để ký' : 'Cần PIN để giải mã/xác thực');
    }
    await _verify(ref, pin);
  }

  // ─── Khoá công khai ──────────────────────────────────────────────

  /// Đọc khoá công khai của một khe (không cần PIN). Kết quả được nhớ trong
  /// kết nối này.
  Future<CardPublicKey> readPublicKey(CardKeySlot slot) =>
      _run(() => _publicKey(slot));

  Future<CardPublicKey> _publicKey(CardKeySlot slot) async {
    final cached = _publicKeys[slot];
    if (cached != null) return cached;
    final data = await _expectOk(
        _send(Apdu.build(0x00, 0x47, 0x81, 0x00,
            data: [slot.crt, 0x00], le: 0)),
        'Đọc khoá công khai ${slot.name}');
    final key = CardPublicKey.fromCardDo(data, _info.algorithmOf(slot));
    _publicKeys[slot] = key;
    return key;
  }

  // ─── Ký ──────────────────────────────────────────────────────────

  /// Băm [message] rồi ký bằng khoá ký.
  ///
  /// [hash] mặc định: SHA-256 cho RSA; với ECC thì theo độ dài đường cong
  /// (P-384 → SHA-384, P-521 → SHA-512).
  ///
  /// Trả về chữ ký thô: RSA PKCS#1 v1.5, hoặc ECDSA `r ‖ s` (dùng
  /// [EcdsaSignature.rawToDer] nếu cần DER).
  Future<Uint8List> sign(List<int> message,
      {HashAlgorithm? hash, bool verifyResult = true}) {
    final h = hash ?? _defaultHash(CardKeySlot.signature);
    return signDigest(h.hash(message), verifyResult: verifyResult);
  }

  /// Ký một giá trị băm có sẵn (32/48/64 byte = SHA-256/384/512).
  ///
  /// [verifyResult] kiểm chữ ký bằng khoá công khai trước khi trả về. Chữ ký
  /// RSA-CRT bị lỗi phần cứng mà lọt ra ngoài là đủ để phân tích ra khoá riêng
  /// (tấn công Bellcore), nên mặc định là bật — chi phí chỉ một lần đọc khoá
  /// công khai cho cả kết nối.
  Future<Uint8List> signDigest(Uint8List digest, {bool verifyResult = true}) =>
      _run(() async {
        final alg = _info.algorithmOf(CardKeySlot.signature);
        final payload = _signaturePayload(alg, digest, 'Khoá ký');
        await _ensureVerified(0x81);
        final ApduResponse resp;
        try {
          resp = await _sendData(0x2A, 0x9E, 0x9A, payload);
        } finally {
          // Thẻ "PIN một chữ ký" xoá trạng thái 0x81 sau mỗi lần PSO:CDS, kể cả
          // khi lệnh thất bại. Giữ cờ cũ thì lần sau báo lỗi khó hiểu.
          if (_info.pinStatus.singleUseForSigning) _signingVerified = false;
        }
        if (!resp.isOk) throw PgpCardException.fromSw(resp.sw, 'Ký');
        if (verifyResult) {
          final pub = await _publicKey(CardKeySlot.signature);
          if (!pub.verifyDigest(digest, resp.data)) {
            throw const PgpCardException(CardStatus.unknownError,
                'Chữ ký thẻ trả về không khớp khoá công khai — đã chặn lại');
          }
        }
        return resp.data;
      });

  // ─── Ký bằng vân tay (applet BMC, [bmcFingerprintAid]) ───────────

  /// Như [sign], nhưng mở khoá ký bằng **vân tay** trên S-USB Pro thay cho
  /// PIN. Chỉ dùng với applet [bmcFingerprintAid]; applet OpenPGP thường vẫn
  /// ký bằng [sign] như cũ.
  ///
  /// Lệnh ký chờ người dùng chạm cảm biến; [onFingerprint] nhận
  /// [FingerprintStep.touchToSign] ngay trước đó. Lỗi có
  /// [PgpCardException.fingerprint]; gặp [FingerprintFailure.notEnrolled] thì
  /// gọi [enrollFingerprint] (cần PIN một lần).
  Future<Uint8List> signWithFingerprint(List<int> message,
      {HashAlgorithm? hash, bool verifyResult = true}) {
    final h = hash ?? _defaultHash(CardKeySlot.signature);
    return signDigestWithFingerprint(h.hash(message), verifyResult: verifyResult);
  }

  /// Như [signDigest], nhưng bằng vân tay (xem [signWithFingerprint]).
  Future<Uint8List> signDigestWithFingerprint(Uint8List digest,
          {bool verifyResult = true}) =>
      _run(() async {
        final fp = _requireFingerprintApplet();
        final alg = _info.algorithmOf(CardKeySlot.signature);
        final payload = _signaturePayload(alg, digest, 'Khoá ký');

        // Báo trước, không tốn lượt thử trên thẻ.
        if (fp.signMode == FingerprintMode.pinOnly) {
          throw const PgpCardException(CardStatus.operationNotSupported,
              'Thẻ đang đặt chế độ chỉ PIN — ký bằng sign() với PIN');
        }
        if (!fp.paired) {
          throw const PgpCardException(CardStatus.operationNotSupported,
              'Thẻ chưa ghép cặp với cảm biến của S-USB',
              fingerprint: FingerprintFailure.notPaired);
        }
        if (!fp.isEnrolled) {
          throw const PgpCardException(CardStatus.authError,
              'Chưa đăng ký vân tay — nhập PIN để đăng ký',
              fingerprint: FingerprintFailure.notEnrolled);
        }
        if (fp.isBlocked) {
          throw const PgpCardException(CardStatus.authError,
              'Vân tay đã bị khoá — ký bằng PIN (cũng mở khoá vân tay)',
              retriesLeft: 0, fingerprint: FingerprintFailure.blocked);
        }

        // Ở chế độ PIN-hoặc-vân-tay, thẻ dùng PIN nếu PIN đang xác thực. Huỷ
        // trạng thái đó để chữ ký này chắc chắn đi qua vân tay.
        if (_signingVerified) {
          await _transmit(Apdu.build(0x00, 0x20, 0xFF, 0x81));
          _signingVerified = false;
        }

        onFingerprint?.call(const FingerprintPrompt(FingerprintStep.touchToSign));
        final resp = await _sendData(0x2A, 0x9E, 0x9A, payload);
        if (!resp.isOk) throw await _fingerSignError(resp.sw);
        _fingerprint = fp.copyWith(triesLeft: fp.maxTries);

        if (verifyResult) {
          final pub = await _publicKey(CardKeySlot.signature);
          if (!pub.verifyDigest(digest, resp.data)) {
            throw const PgpCardException(CardStatus.unknownError,
                'Chữ ký thẻ trả về không khớp khoá công khai — đã chặn lại');
          }
        }
        return resp.data;
      });

  Future<PgpCardException> _fingerSignError(int sw,
      {String verb = 'ký', String operation = 'Ký bằng vân tay'}) async {
    if (sw == 0x91F0) {
      // Thẻ cần cảm biến nhưng không ai trả lời: đầu đọc không phải S-USB có
      // firmware vân tay. Lần thử đã bị trừ trên thẻ.
      await _refreshFingerprint();
      return PgpCardException(CardStatus.operationNotSupported,
          'Đầu đọc này không có cảm biến vân tay (hoặc firmware S-USB cũ) — nhập PIN để $verb',
          sw: sw, fingerprint: FingerprintFailure.noSensor);
    }
    final fp = await _refreshFingerprint();
    if ((sw & 0xFFF0) == 0x63C0) {
      final left = sw & 0x0F;
      return PgpCardException(CardStatus.authError,
          'Vân tay không khớp, còn $left lần thử',
          sw: sw, retriesLeft: left, fingerprint: FingerprintFailure.noMatch);
    }
    return switch (sw) {
      0x6983 => PgpCardException(CardStatus.authError,
          'Vân tay đã bị khoá — nhập PIN để $verb (và mở khoá vân tay)',
          sw: sw, retriesLeft: 0, fingerprint: FingerprintFailure.blocked),
      0x6985 when fp != null && !fp.paired => PgpCardException(
          CardStatus.operationNotSupported,
          'Thẻ chưa ghép cặp với cảm biến của S-USB',
          sw: sw, fingerprint: FingerprintFailure.notPaired),
      0x6985 => PgpCardException(CardStatus.authError,
          'Chưa đăng ký vân tay — nhập PIN để đăng ký',
          sw: sw, fingerprint: FingerprintFailure.notEnrolled),
      // Kết quả cảm biến có MAC sai: khoá ghép cặp của thẻ và S-USB khác nhau.
      0x6982 => PgpCardException(CardStatus.authError,
          'Thẻ không tin kết quả cảm biến (khoá ghép cặp không khớp)',
          sw: sw, fingerprint: FingerprintFailure.notPaired),
      0x6F00 => PgpCardException(CardStatus.communicationError,
          'S-USB không đọc được cảm biến vân tay',
          sw: sw, fingerprint: FingerprintFailure.sensorError),
      _ => PgpCardException.fromSw(sw, operation),
    };
  }

  // ─── Vân tay: giải mã / xác thực (khoá DEC, AUT) ─────────────────
  //
  // Hàm RIÊNG cho applet vân tay; decipherRsa/ecdh/unwrapKey/authenticate cũ
  // không đổi (vẫn cần PIN 82).

  /// Báo trước (không tốn lượt thử) khi chưa dùng được vân tay; [verb] là
  /// "giải mã" / "xác thực" trong câu báo lỗi.
  FingerprintStatus _fingerPrecheck(String verb) {
    final fp = _requireFingerprintApplet();
    if (fp.mode == FingerprintMode.pinOnly) {
      throw PgpCardException(CardStatus.operationNotSupported,
          'Thẻ đang đặt chế độ chỉ PIN — $verb bằng PIN');
    }
    if (!fp.paired) {
      throw const PgpCardException(CardStatus.operationNotSupported,
          'Thẻ chưa ghép cặp với cảm biến của S-USB',
          fingerprint: FingerprintFailure.notPaired);
    }
    if (!fp.isEnrolled) {
      throw const PgpCardException(CardStatus.authError,
          'Chưa đăng ký vân tay — nhập PIN để đăng ký',
          fingerprint: FingerprintFailure.notEnrolled);
    }
    if (fp.isBlocked) {
      throw PgpCardException(CardStatus.authError,
          'Vân tay đã bị khoá — $verb bằng PIN (cũng mở khoá vân tay)',
          retriesLeft: 0, fingerprint: FingerprintFailure.blocked);
    }
    return fp;
  }

  /// Gửi một lệnh dùng khoá DEC/AUT qua vân tay: huỷ PIN 82 đang mở (để chắc
  /// chắn đi qua vân tay), nhắc chạm, gửi, ánh xạ lỗi.
  Future<Uint8List> _fingerOp82(int ins, int p1, int p2, List<int> data,
      {required FingerprintStep step,
      required String verb,
      required String operation}) async {
    final fp = _fingerPrecheck(verb);
    if (_otherVerified) {
      await _transmit(Apdu.build(0x00, 0x20, 0xFF, 0x82));
      _otherVerified = false;
    }
    onFingerprint?.call(FingerprintPrompt(step));
    final resp = await _sendData(ins, p1, p2, data);
    if (!resp.isOk) {
      throw await _fingerSignError(resp.sw, verb: verb, operation: operation);
    }
    _fingerprint = fp.copyWith(triesLeft: fp.maxTries);
    return resp.data;
  }

  /// Như [authenticate], nhưng bằng vân tay thay cho PIN 82 (chỉ applet
  /// [bmcFingerprintAid]). [onFingerprint] nhận
  /// [FingerprintStep.touchToAuthenticate] ngay trước khi chờ chạm.
  Future<Uint8List> authenticateWithFingerprint(Uint8List digest,
          {bool verifyResult = true}) =>
      _run(() async {
        _requireFingerprintApplet();
        final alg = _info.algorithmOf(CardKeySlot.authentication);
        final payload = _signaturePayload(alg, digest, 'Khoá xác thực');
        final data = await _fingerOp82(0x88, 0x00, 0x00, payload,
            step: FingerprintStep.touchToAuthenticate,
            verb: 'xác thực',
            operation: 'Xác thực bằng vân tay');
        if (verifyResult) {
          final pub = await _publicKey(CardKeySlot.authentication);
          if (!pub.verifyDigest(digest, data)) {
            throw const PgpCardException(CardStatus.unknownError,
                'Chữ ký xác thực không khớp khoá công khai — đã chặn lại');
          }
        }
        return data;
      });

  /// Như [decipherRsa], nhưng bằng vân tay (cùng cảnh báo: hàm thô).
  Future<Uint8List> decipherRsaWithFingerprint(Uint8List ciphertext) =>
      _run(() {
        _requireFingerprintApplet();
        return _decipherRsa(ciphertext, finger: true);
      });

  /// Như [ecdh], nhưng bằng vân tay (cùng cảnh báo: hàm thô).
  Future<Uint8List> ecdhWithFingerprint(Uint8List ephemeralPoint) =>
      _run(() {
        _requireFingerprintApplet();
        return _ecdh(ephemeralPoint, finger: true);
      });

  /// Như [unwrapKey], nhưng mở khoá giải mã bằng vân tay.
  Future<Uint8List> unwrapKeyWithFingerprint(Uint8List blob,
          {required String context}) =>
      _run(() {
        _requireFingerprintApplet();
        return _unwrap(blob, context: context, finger: true);
      });

  // ─── Vân tay: đăng ký / xoá (PIN người dùng) ─────────────────────

  /// Đăng ký một ngón vào khe [slot] (mặc định: khe trống đầu tiên; applet
  /// hiện tại có 1 khe, đăng ký lại khe 0 là thay ngón cũ). Cần PIN
  /// người dùng; người dùng chạm cảm biến nhiều lần — [onFingerprint] báo
  /// từng bước. Một lần chạm hỏng được thử lại tối đa [attemptsPerTouch] lần.
  ///
  /// PIN vừa nhập vẫn mở khoá ký cho chữ ký kế tiếp (thẻ "PIN một chữ ký").
  Future<FingerprintStatus> enrollFingerprint(
          {required String pin, int? slot, int attemptsPerTouch = 3}) =>
      _run(() async {
        final fp = _requireFingerprintApplet();
        if (!fp.paired) {
          throw const PgpCardException(CardStatus.operationNotSupported,
              'Thẻ chưa ghép cặp với cảm biến của S-USB',
              fingerprint: FingerprintFailure.notPaired);
        }
        final target = slot ?? fp.firstFreeSlot ?? 0;
        if (target < 0 || target >= fp.slotCount) {
          throw ArgumentError('Khe vân tay phải trong 0–${fp.slotCount - 1}');
        }
        await _verifyUserPin(pin);

        const samples = 4;
        var sample = 1;
        var attempts = 0;
        onFingerprint?.call(const FingerprintPrompt(FingerprintStep.touchSample,
            sample: 1, samples: samples));
        var resp = await _send(Apdu.build(0x80, 0xE1, 0x00, target, le: 0));
        while (true) {
          if (resp.isOk) {
            final remaining = resp.data.isEmpty ? 0 : resp.data[0];
            if (remaining == 0) break;
            sample = samples - remaining + 1;
            attempts = 0;
            onFingerprint?.call(FingerprintPrompt(FingerprintStep.touchSample,
                sample: sample, samples: samples));
          } else if (resp.sw1 == 0x6F && resp.sw != 0x6F00) {
            // Lỗi cảm biến cho mẫu này (không thấy ngón, ảnh kém, hết giờ)
            if (++attempts >= attemptsPerTouch) {
              throw PgpCardException(CardStatus.communicationError,
                  'Không đọc được vân tay ở mẫu $sample (${_sensorText(resp.sw)})',
                  sw: resp.sw,
                  fingerprint: FingerprintFailure.sensorError,
                  enrollStop: FingerprintEnrollStop(
                      FingerprintEnrollStage.captureSample,
                      sample: sample));
            }
            onFingerprint?.call(FingerprintPrompt(FingerprintStep.retrySample,
                sample: sample, samples: samples));
          } else if (resp.sw == 0x6985 && sample > 1) {
            // Cảm biến không ghép/lưu được các mẫu: thẻ đã huỷ phiên đăng ký.
            throw PgpCardException(CardStatus.communicationError,
                'Cảm biến không ghép được các mẫu vân tay — đăng ký lại',
                sw: resp.sw, fingerprint: FingerprintFailure.sensorError);
          } else {
            throw _enrollError(resp.sw);
          }
          resp = await _send(Apdu.build(0x80, 0xE1, 0x01, 0x00, le: 0));
        }

        attempts = 0;
        while (true) {
          onFingerprint?.call(const FingerprintPrompt(FingerprintStep.touchToConfirm));
          resp = await _send(Apdu.build(0x80, 0xE1, 0x02, 0x00));
          if (resp.isOk) break;
          if (resp.sw != 0x6982 || ++attempts >= attemptsPerTouch) {
            throw resp.sw == 0x6982
                ? const PgpCardException(CardStatus.authError,
                    'Lần chạm xác nhận không khớp ngón vừa đăng ký',
                    sw: 0x6982,
                    fingerprint: FingerprintFailure.noMatch,
                    enrollStop:
                        FingerprintEnrollStop(FingerprintEnrollStage.confirm))
                : _enrollError(resp.sw);
          }
        }
        return (await _refreshFingerprint())!;
      });

  /// Xoá ngón ở khe [slot]. Cần PIN người dùng.
  Future<FingerprintStatus> deleteFingerprint(
          {required String pin, required int slot}) =>
      _run(() async {
        final fp = _requireFingerprintApplet();
        if (slot < 0 || slot >= fp.slotCount) {
          throw ArgumentError('Khe vân tay phải trong 0–${fp.slotCount - 1}');
        }
        await _verifyUserPin(pin);
        await _expectOk(_send(Apdu.build(0x80, 0xE3, 0x00, slot)), 'Xoá vân tay');
        return (await _refreshFingerprint())!;
      });

  // ─── Vân tay: quản trị (PIN quản trị, PW3) ──────────────────────

  /// Đặt chính sách mở khoá, áp dụng chung cho ký, giải mã và xác thực (tên
  /// tham số [signMode] giữ từ bản đầu). Ghi chính sách cũng đặt lại số lần
  /// thử vân tay về [maxTries] (cách quản trị mở khoá vân tay).
  Future<FingerprintStatus> setFingerprintPolicy(
          {required String adminPin,
          required FingerprintMode signMode,
          int maxTries = 5}) =>
      _run(() async {
        _requireFingerprintApplet();
        if (maxTries < 1 || maxTries > 15) {
          throw ArgumentError('maxTries phải trong 1–15');
        }
        await _asAdmin(adminPin, () => _expectOk(
            _send(Apdu.build(0x00, 0xDA, 0x01, 0x10,
                data: [signMode.byte, 0x00, maxTries])),
            'Đặt chính sách vân tay'));
        return (await _refreshFingerprint())!;
      });

  /// Xoá mọi ngón đã đăng ký.
  Future<FingerprintStatus> deleteAllFingerprints({required String adminPin}) =>
      _run(() async {
        _requireFingerprintApplet();
        await _asAdmin(adminPin, () => _expectOk(
            _send(Apdu.build(0x80, 0xE3, 0xFF, 0x00)), 'Xoá mọi vân tay'));
        return (await _refreshFingerprint())!;
      });

  /// Ghép cặp applet với **S-USB đang cắm** (PIN quản trị). S-USB tự sinh
  /// khoá ghép cặp K_bio nếu chưa có — riêng từng máy, bọc theo chip, lưu
  /// trong eMMC — và tự ghi vào thẻ bằng lệnh nội bộ; khoá không đi qua máy
  /// tính. Đổi sang S-USB khác, hoặc S-USB bị factory reset, thì ghép lại.
  ///
  /// Đầu đọc không phải S-USB Pro (hoặc firmware cũ) → [FingerprintFailure.noSensor].
  Future<FingerprintStatus> pairWithDevice({required String adminPin}) =>
      _run(() async {
        _requireFingerprintApplet();
        await _asAdmin(adminPin, () async {
          final r = await _transmit(Apdu.build(0x80, 0xE4, 0x00, 0x00));
          switch (r.sw) {
            case 0x9000:
              return null;
            case 0x6D00:
              throw PgpCardException(CardStatus.operationNotSupported,
                  'Đầu đọc này không ghép cặp được: cần S-USB Pro với firmware '
                  'có ghép cặp theo thiết bị',
                  sw: r.sw, fingerprint: FingerprintFailure.noSensor);
            case 0x6F00:
              throw PgpCardException(CardStatus.communicationError,
                  'S-USB không tạo hoặc không lưu được khoá ghép cặp',
                  sw: r.sw, fingerprint: FingerprintFailure.sensorError);
            default:
              throw PgpCardException.fromSw(r.sw, 'Ghép cặp với S-USB');
          }
        });
        return (await _refreshFingerprint())!;
      });

  /// Ghép cặp bằng một khoá 32 byte [key] do máy tính đưa vào.
  ///
  /// **Chỉ cho firmware thử nghiệm** (`SC_BIO_TEST_KEY=1`, khoá công khai
  /// 00..1F). Firmware phát hành tự giữ khoá riêng và từ chối lệnh này
  /// (`6D00`): dùng [pairWithDevice].
  Future<FingerprintStatus> pairFingerprintSensor(
          {required String adminPin, required Uint8List key}) =>
      _run(() async {
        _requireFingerprintApplet();
        if (key.length != 32) throw ArgumentError('Khoá ghép cặp phải dài 32 byte');
        await _asAdmin(adminPin, () => _expectOk(
            _send(Apdu.build(0x80, 0xE2, 0x00, 0x00, data: key)),
            'Ghép cặp cảm biến'));
        return (await _refreshFingerprint())!;
      });

  FingerprintStatus _requireFingerprintApplet() {
    final fp = _fingerprint;
    if (fp == null) {
      throw const PgpCardException(CardStatus.operationNotSupported,
          'Applet này không có vân tay — kết nối với OpenPgpCard.bmcFingerprintAid');
    }
    return fp;
  }

  Future<void> _verifyUserPin(String pin) async {
    final bytes = Uint8List.fromList(utf8.encode(pin));
    try {
      await _verify(0x81, bytes);
    } finally {
      Bytes.wipe(bytes);
    }
  }

  /// Chạy [body] với PIN quản trị đã xác thực, rồi huỷ ngay trạng thái đó.
  Future<void> _asAdmin(String adminPin, Future<Object?> Function() body) async {
    final bytes = Uint8List.fromList(utf8.encode(adminPin));
    try {
      if (bytes.length < 8 || bytes.length > 127) {
        throw const PgpCardException(
            CardStatus.invalidParameters, 'PIN quản trị phải dài 8–127 ký tự');
      }
      final resp = await _transmit(Apdu.build(0x00, 0x20, 0x00, 0x83, data: bytes));
      if (!resp.isOk) throw PgpCardException.fromSw(resp.sw, 'Xác thực PIN quản trị');
      await body();
    } finally {
      Bytes.wipe(bytes);
      try {
        await _transmit(Apdu.build(0x00, 0x20, 0xFF, 0x83));
      } catch (_) {}
    }
  }

  PgpCardException _enrollError(int sw) => switch (sw) {
        0x6985 => PgpCardException(CardStatus.operationNotSupported,
            'Thẻ chưa ghép cặp với cảm biến của S-USB (hoặc phiên đăng ký đã hết)',
            sw: sw, fingerprint: FingerprintFailure.notPaired),
        0x91F0 => PgpCardException(CardStatus.operationNotSupported,
            'Đầu đọc này không có cảm biến vân tay (hoặc firmware S-USB cũ)',
            sw: sw, fingerprint: FingerprintFailure.noSensor),
        0x6F00 => PgpCardException(CardStatus.communicationError,
            'S-USB không đọc được cảm biến vân tay',
            sw: sw, fingerprint: FingerprintFailure.sensorError),
        _ => PgpCardException.fromSw(sw, 'Đăng ký vân tay'),
      };

  static String _sensorText(int sw) => switch (sw) {
        0x6F02 => 'không thấy ngón tay',
        0x6F03 => 'ảnh vân tay kém',
        0x6F05 => 'hết thời gian chờ',
        0x6F04 => 'ngón đã được đăng ký',
        0x6F06 => 'bộ nhớ cảm biến đầy',
        _ => 'lỗi cảm biến ${swHex(sw)}',
      };

  /// INTERNAL AUTHENTICATE bằng khoá xác thực (đăng nhập, TLS client, SSH…).
  ///
  /// Cần PIN chế độ 0x82. Đầu vào là giá trị băm; với RSA thư viện tự bọc
  /// thành DigestInfo.
  Future<Uint8List> authenticate(Uint8List digest, {bool verifyResult = true}) =>
      _run(() async {
        final alg = _info.algorithmOf(CardKeySlot.authentication);
        final payload = _signaturePayload(alg, digest, 'Khoá xác thực');
        await _ensureVerified(0x82);
        final data = await _expectOk(
            _sendData(0x88, 0x00, 0x00, payload), 'INTERNAL AUTHENTICATE');
        if (verifyResult) {
          final pub = await _publicKey(CardKeySlot.authentication);
          if (!pub.verifyDigest(digest, data)) {
            throw const PgpCardException(CardStatus.unknownError,
                'Chữ ký xác thực không khớp khoá công khai — đã chặn lại');
          }
        }
        return data;
      });

  Uint8List _signaturePayload(CardAlgorithm alg, Uint8List digest, String what) {
    switch (alg) {
      case RsaAlgorithm():
        return HashAlgorithm.forDigestLength(digest.length).digestInfo(digest);
      case EcAlgorithm(usage: EcUsage.ecdsa):
        if (![32, 48, 64].contains(digest.length)) {
          throw ArgumentError('Giá trị băm phải dài 32/48/64 byte');
        }
        return digest;
      case EcAlgorithm(usage: EcUsage.ecdh):
        throw PgpCardException(CardStatus.operationNotSupported,
            '$what là khoá ECDH, không ký được');
      case UnknownAlgorithm():
        throw PgpCardException(CardStatus.operationNotSupported,
            '$what dùng thuật toán chưa hỗ trợ: $alg');
    }
  }

  HashAlgorithm _defaultHash(CardKeySlot slot) => switch (_info.algorithmOf(slot)) {
        EcAlgorithm(:final curve) => curve.defaultHash,
        _ => HashAlgorithm.sha256,
      };

  // ─── Giải mã thô ─────────────────────────────────────────────────

  /// PSO:DECIPHER RSA (PKCS#1 v1.5) — trả về bản rõ.
  ///
  /// **Hàm thô, không có phân tách miền.** Ai gọi được hàm này với PIN đã
  /// xác thực là giải được *mọi* bản mã gửi tới thẻ, kể cả bản mã của ứng dụng
  /// khác. Chỉ dùng để tương thích định dạng cũ (S-Mail v2). Dữ liệu mới nên
  /// dùng [unwrapKey].
  Future<Uint8List> decipherRsa(Uint8List ciphertext) =>
      _run(() => _decipherRsa(ciphertext));

  Future<Uint8List> _decipherRsa(Uint8List ciphertext, {bool finger = false}) async {
    final alg = _info.algorithmOf(CardKeySlot.decryption);
    if (alg is! RsaAlgorithm) {
      throw PgpCardException(CardStatus.operationNotSupported,
          'Khoá giải mã không phải RSA ($alg)');
    }
    final expected = (alg.modulusBits + 7) >> 3;
    if (ciphertext.length != expected) {
      throw ArgumentError('Bản mã RSA phải dài $expected byte, '
          'nhận ${ciphertext.length}');
    }
    final input = Bytes.concat([[0x00], ciphertext]);
    if (finger) {
      return _fingerOp82(0x2A, 0x80, 0x86, input,
          step: FingerprintStep.touchToDecrypt,
          verb: 'giải mã',
          operation: 'Giải mã bằng vân tay');
    }
    await _ensureVerified(0x82);
    return _expectOk(_sendData(0x2A, 0x80, 0x86, input), 'Giải mã');
  }

  /// ECDH với khoá giải mã — trả về toạ độ X của điểm chung.
  ///
  /// **Hàm thô** (xem cảnh báo ở [decipherRsa]). Dùng [unwrapKey] cho dữ liệu
  /// mới.
  Future<Uint8List> ecdh(Uint8List ephemeralPoint) =>
      _run(() => _ecdh(ephemeralPoint));

  Future<Uint8List> _ecdh(Uint8List ephemeralPoint, {bool finger = false}) async {
    final alg = _info.algorithmOf(CardKeySlot.decryption);
    if (alg is! EcAlgorithm || alg.usage != EcUsage.ecdh) {
      throw PgpCardException(CardStatus.operationNotSupported,
          'Khoá giải mã không phải ECDH ($alg)');
    }
    // Kiểm điểm phía máy chủ trước: gửi điểm ngoài đường cong cho thẻ là để
    // lộ khoá riêng (invalid-curve), và thẻ không phải lúc nào cũng tự kiểm.
    EcCardPublicKey(curve: alg.curve, point: ephemeralPoint);
    final template = Tlv.encode(0xA6,
        Tlv.encode(0x7F49, Tlv.encode(0x86, ephemeralPoint)));
    final Uint8List z;
    if (finger) {
      z = await _fingerOp82(0x2A, 0x80, 0x86, template,
          step: FingerprintStep.touchToDecrypt,
          verb: 'giải mã',
          operation: 'ECDH bằng vân tay');
    } else {
      await _ensureVerified(0x82);
      z = await _expectOk(_sendData(0x2A, 0x80, 0x86, template), 'ECDH');
    }
    if (z.length != alg.curve.fieldBytes) {
      throw PgpCardException(CardStatus.unknownError,
          'Bí mật ECDH dài ${z.length} byte, mong đợi ${alg.curve.fieldBytes}');
    }
    return z;
  }

  // ─── Wrap / unwrap ───────────────────────────────────────────────

  /// Mở một khoá đã bọc bằng [KeyWrap.wrap] cho khoá giải mã của thẻ này.
  ///
  /// [context] phải trùng với lúc bọc. Nó buộc khoá vào đúng mục đích sử
  /// dụng: một blob bọc cho `"app-A/files"` không mở được dưới tên
  /// `"app-B/backup"`, và không có cách nào lừa thẻ trả về khoá thô.
  Future<Uint8List> unwrapKey(Uint8List blob, {required String context}) =>
      _run(() => _unwrap(blob, context: context));

  Future<Uint8List> _unwrap(Uint8List blob,
      {required String context, bool finger = false}) async {
        final parsed = KeyWrap.parse(blob);
        final pub = await _publicKey(CardKeySlot.decryption);
        if (!Bytes.constantTimeEquals(parsed.keyId, pub.keyId)) {
          throw const PgpCardException(CardStatus.invalidParameters,
              'Khoá này không được bọc cho thẻ đang dùng');
        }
        return KeyWrap.open(
          parsed,
          recipient: pub,
          context: context,
          recoverSecret: (enc) => switch (parsed.algorithm) {
            KeyWrapAlgorithm.rsa => _decipherRsa(enc, finger: finger),
            KeyWrapAlgorithm.ecdh => _ecdh(enc, finger: finger),
          },
        );
  }

  /// Như [unwrapKey], nhưng tự chọn trong [blobs] blob dành cho thẻ này.
  ///
  /// Dùng khi một khoá được bọc cho nhiều thẻ (thẻ chính + dự phòng).
  Future<Uint8List> unwrapKeyFromAny(List<Uint8List> blobs,
      {required String context}) async {
    final pub = await readPublicKey(CardKeySlot.decryption);
    for (final b in blobs) {
      final id = KeyWrap.tryKeyIdOf(b);
      if (id != null && Bytes.constantTimeEquals(id, pub.keyId)) {
        return unwrapKey(b, context: context);
      }
    }
    throw const PgpCardException(CardStatus.invalidParameters,
        'Không có blob nào được bọc cho thẻ đang dùng');
  }

  // ─── Khác ────────────────────────────────────────────────────────

  /// Byte ngẫu nhiên từ bộ sinh số ngẫu nhiên phần cứng của thẻ.
  ///
  /// Không cần cho [KeyWrap] (CSPRNG của hệ điều hành là đủ); dùng khi chính
  /// sách đòi entropy từ phần cứng.
  Future<Uint8List> getChallenge(int length) => _run(() async {
        if (length < 1 ||
            (_info.maxChallengeLength > 0 && length > _info.maxChallengeLength)) {
          throw ArgumentError('Độ dài phải 1–${_info.maxChallengeLength}');
        }
        final data = await _expectOk(
            _send(Apdu.build(0x00, 0x84, 0x00, 0x00, le: length)),
            'GET CHALLENGE');
        if (data.length != length) {
          throw const PgpCardException(
              CardStatus.unknownError, 'GET CHALLENGE trả sai độ dài');
        }
        return data;
      });
}
