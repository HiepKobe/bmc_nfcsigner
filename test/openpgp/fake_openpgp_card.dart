import 'dart:typed_data';

import 'package:nfcsigner/nfcsigner.dart';
import 'package:nfcsigner/src/openpgp/bytes.dart';
import 'package:nfcsigner/src/openpgp/tlv.dart';
import 'package:pointycastle/export.dart';

/// Khoá riêng của một khe trên thẻ giả lập.
sealed class FakeKey {
  CardAlgorithm get algorithm;
  CardPublicKey get publicKey;
}

class FakeRsaKey extends FakeKey {
  final RSAPrivateKey priv;
  final RSAPublicKey pub;
  FakeRsaKey(this.priv, this.pub);

  static FakeRsaKey generate(int bits) {
    final gen = RSAKeyGenerator()
      ..init(ParametersWithRandom(
          RSAKeyGeneratorParameters(BigInt.from(65537), bits, 64),
          Bytes.secureRandom()));
    final pair = gen.generateKeyPair();
    return FakeRsaKey(pair.privateKey as RSAPrivateKey, pair.publicKey as RSAPublicKey);
  }

  @override
  CardAlgorithm get algorithm =>
      RsaAlgorithm(modulusBits: pub.modulus!.bitLength, exponentBits: 17);

  @override
  CardPublicKey get publicKey =>
      RsaCardPublicKey(modulus: pub.modulus!, exponent: pub.exponent!);
}

class FakeEcKey extends FakeKey {
  final CardCurve curve;
  final EcUsage usage;
  final ECPrivateKey priv;
  final ECPublicKey pub;
  FakeEcKey(this.curve, this.usage, this.priv, this.pub);

  static FakeEcKey generate(CardCurve curve, EcUsage usage) {
    final gen = ECKeyGenerator()
      ..init(ParametersWithRandom(
          ECKeyGeneratorParameters(curve.domain), Bytes.secureRandom()));
    final pair = gen.generateKeyPair();
    return FakeEcKey(curve, usage, pair.privateKey as ECPrivateKey,
        pair.publicKey as ECPublicKey);
  }

  @override
  CardAlgorithm get algorithm => EcAlgorithm(curve: curve, usage: usage);

  @override
  CardPublicKey get publicKey =>
      EcCardPublicKey(curve: curve, point: pub.Q!.getEncoded(false));
}

/// Thẻ OpenPGP giả lập đủ để kiểm tầng giao thức của thư viện.
///
/// Mô phỏng các đặc điểm của applet smartpgp3 có ảnh hưởng tới máy khách:
/// phản hồi cắt từng khối 250 byte (`61xx`), command chaining, PW1 hai chế
/// độ dùng chung bộ đếm, và "PIN chỉ dùng cho một chữ ký".
/// Một lần chạm cảm biến trong kịch bản test.
enum FakeTouch { match, noMatch, noFinger, lowQuality }

/// Applet BMC có vân tay + firmware S-USB, nhìn từ phía host: vòng 91F0 chạy
/// trong firmware nên host chỉ thấy lệnh chạy lâu hơn. Các lần chạm lấy lần
/// lượt từ [touches] (hết thì coi như [FakeTouch.match]).
class FakeFingerprint {
  int mode; // 0 PIN, 1 PIN hoặc vân tay, 2 chỉ vân tay
  int maxTries;
  int tries;
  int mask;
  bool paired;
  /// Đầu đọc không có cảm biến / firmware cũ: thẻ trả 91F0 tới host.
  bool noSensor = false;
  /// Khoá ghép cặp của thẻ và S-USB khác nhau: MAC sai -> 6982.
  bool keyMismatch = false;
  /// Firmware giai đoạn 3: ghép bằng 80 E4, 80 E2 từ máy tính bị chặn.
  bool deviceKeys = true;
  final List<FakeTouch> touches = [];

  // phiên đăng ký
  int? _slot;
  int _samples = 0;
  bool _stored = false;

  FakeFingerprint({this.mode = 1, this.maxTries = 5, int? tries, this.mask = 0,
      this.paired = true})
      : tries = tries ?? maxTries;

  FakeTouch _touch() => touches.isEmpty ? FakeTouch.match : touches.removeAt(0);

  Uint8List status() => Uint8List.fromList(
      [1, mode, mode, maxTries, tries, mask, paired ? 1 : 0, 1]);
}

class FakeOpenPgpCard implements ApduTransport {
  final Map<CardKeySlot, FakeKey> keys;
  String pin;
  final bool singleUseSigningPin;

  /// Chứng thư của từng khe (DO 7F21, occurrence theo SELECT DATA).
  final Map<CardKeySlot, Uint8List> certificates = {};

  /// Applet cũ không có SELECT DATA (chỉ một chứng thư, của khe AUT).
  bool noSelectData = false;
  int _certOccurrence = 0;
  String? resetCode;

  /// Làm hỏng một byte của chữ ký trả về — để kiểm bước tự xác minh.
  bool corruptSignatures = false;

  int retries = 3;
  bool verified81 = false;
  bool verified82 = false;
  bool closed = false;
  final List<Uint8List> log = [];

  /// `null`: applet OpenPGP thường (không có DO 0111).
  final FakeFingerprint? fingerprint;
  String adminPin;
  bool verified83 = false;

  final BytesBuilder _chain = BytesBuilder();
  Uint8List _pendingOut = Uint8List(0);

  static const int _maxOut = 250;

  FakeOpenPgpCard({
    required this.keys,
    this.pin = '123456',
    this.singleUseSigningPin = true,
    this.fingerprint,
    this.adminPin = '12345678',
  });

  @override
  String get description => 'Fake';

  @override
  bool get isContactless => false;

  @override
  Future<void> close({String? message}) async => closed = true;

  @override
  Future<Uint8List> transmit(Uint8List apdu) async {
    if (closed) throw StateError('closed');
    log.add(Uint8List.fromList(apdu));
    final cla = apdu[0], ins = apdu[1], p1 = apdu[2], p2 = apdu[3];
    var data = Uint8List(0);
    if (apdu.length > 5) data = Uint8List.sublistView(apdu, 5, 5 + apdu[4]);

    if (ins == 0xC0) return _out(_pendingOut);

    if (cla & 0x10 != 0) {
      _chain.add(data);
      return _sw(0x9000);
    }
    if (_chain.length > 0) {
      _chain.add(data);
      data = _chain.takeBytes();
    }

    try {
      return switch (ins) {
        0xA4 => _sw(0x9000),
        0xA5 when !noSelectData => _selectData(p1, data),
        0x24 => _changeRef(p2, data),
        0x2C => _resetRetry(p1, data),
        0xCA => _getData((p1 << 8) | p2),
        0x20 => _verifyCmd(p1, p2, data),
        0x47 => _readKey(data),
        0x2A when p1 == 0x9E && p2 == 0x9A => _pso(data),
        0xDA => _putData((p1 << 8) | p2, data),
        0xE1 when cla == 0x80 => _enroll(p1, p2),
        0xE2 when cla == 0x80 => fingerprint?.deviceKeys == true ? _sw(0x6D00) : _pair(data),
        0xE4 when cla == 0x80 => _pairWithDevice(p1, p2),
        0xE3 when cla == 0x80 => _delete(p1, p2),
        0x88 => _viaFinger82(() => _sign(CardKeySlot.authentication, data, viaFinger: true)),
        0x2A when p1 == 0x80 && p2 == 0x86 => _viaFinger82(() => _decipher(data, viaFinger: true)),
        0x84 => _out(Bytes.random(apdu[4] == 0 ? 256 : apdu[4])),
        _ => _sw(0x6D00),
      };
    } on _Sw catch (e) {
      return _sw(e.sw);
    }
  }

  Uint8List _sw(int sw) => Uint8List.fromList([sw >> 8, sw & 0xFF]);

  Uint8List _out(Uint8List data) {
    if (data.length <= _maxOut) {
      _pendingOut = Uint8List(0);
      return Bytes.concat([data, _sw(0x9000)]);
    }
    _pendingOut = Uint8List.fromList(data.sublist(_maxOut));
    final left = _pendingOut.length > 255 ? 0 : _pendingOut.length;
    return Bytes.concat([data.sublist(0, _maxOut), [0x61, left]]);
  }

  Uint8List _attr(CardKeySlot slot) {
    final a = keys[slot]?.algorithm;
    return switch (a) {
      RsaAlgorithm(:final modulusBits) =>
        Uint8List.fromList([0x01, ...Bytes.u16(modulusBits), 0x00, 0x11, 0x00]),
      EcAlgorithm(:final curve, :final usage) => Uint8List.fromList(
          [usage == EcUsage.ecdh ? 0x12 : 0x13, ...curve.oid]),
      _ => Uint8List.fromList([0x01, 0x08, 0x00, 0x00, 0x11, 0x00]),
    };
  }

  Uint8List _c4() => Uint8List.fromList(
      [singleUseSigningPin ? 0x00 : 0x01, 0x7F, 0x7F, 0x7F, retries, 3, 3]);

  Uint8List _getData(int tag) {
    switch (tag) {
      case 0x6E:
        final aid = Bytes.fromHex(fingerprint == null
            ? 'D2760001240103040001DEADBEEF0000'
            : 'F0424D4350470100424DDEADBEEF0000');
        final caps = Uint8List.fromList(
            [0x40, 0x00, 0x00, 0x20, 0x08, 0x00, 0x00, 0xFF, 0x00, 0x00]);
        final disc = Bytes.concat([
          Tlv.encode(0xC0, caps),
          Tlv.encode(0xC1, _attr(CardKeySlot.signature)),
          Tlv.encode(0xC2, _attr(CardKeySlot.decryption)),
          Tlv.encode(0xC3, _attr(CardKeySlot.authentication)),
          Tlv.encode(0xC4, _c4()),
          Tlv.encode(0xC5, Uint8List(60)),
        ]);
        return _out(Tlv.encode(0x6E,
            Bytes.concat([Tlv.encode(0x4F, aid), Tlv.encode(0x73, disc)])));
      case 0xC4:
        return _out(_c4());
      case 0x7F21:
        final slot = CardKeySlot.values
            .firstWhere((s) => s.certificateOccurrence == _certOccurrence);
        _certOccurrence = 0;
        return _out(certificates[slot] ?? Uint8List(0));
      case 0x0111 when fingerprint != null:
        return _out(fingerprint!.status());
      default:
        throw _Sw(0x6A88);
    }
  }

  Uint8List _selectData(int p1, Uint8List data) {
    if (p1 > 2 || data.length != 6 || data[0] != 0x60 || data[2] != 0x5C) throw _Sw(0x6A80);
    _certOccurrence = p1;
    return _sw(0x9000);
  }

  Uint8List _changeRef(int ref, Uint8List data) {
    final old = ref == 0x83 ? adminPin : pin;
    final given = String.fromCharCodes(data);
    if (!given.startsWith(old)) {
      if (ref == 0x81) retries--;
      throw _Sw(0x63C0 | retries);
    }
    final next = given.substring(old.length);
    if (ref == 0x83) {
      adminPin = next;
    } else {
      pin = next;
      verified81 = verified82 = false;
    }
    return _sw(0x9000);
  }

  Uint8List _resetRetry(int p1, Uint8List data) {
    final s = String.fromCharCodes(data);
    if (p1 == 0x02) {
      if (!verified83) throw _Sw(0x6982);
      pin = s;
    } else {
      final rc = resetCode;
      if (rc == null || !s.startsWith(rc)) throw _Sw(0x6982);
      pin = s.substring(rc.length);
    }
    retries = 3;
    verified81 = verified82 = false;
    return _sw(0x9000);
  }

  Uint8List _verifyCmd(int p1, int ref, Uint8List data) {
    if (p1 == 0xFF) {
      if (ref == 0x81) verified81 = false;
      if (ref == 0x82) verified82 = false;
      if (ref == 0x83) verified83 = false;
      return _sw(0x9000);
    }
    if (ref == 0x83) {
      if (String.fromCharCodes(data) != adminPin) throw _Sw(0x63C2);
      verified83 = true;
      return _sw(0x9000);
    }
    final r = _verify(ref, data);
    final fp = fingerprint;
    if (fp != null && fp.mode == 1) fp.tries = fp.maxTries; // VERIFY 81 hoặc 82
    return r;
  }

  // ─── vân tay (applet + firmware) ───

  Uint8List _pso(Uint8List data) {
    final fp = fingerprint;
    final pinOk = verified81;
    if (fp == null || (fp.mode != 2 && pinOk)) return _sign(CardKeySlot.signature, data);
    if (fp.mode == 0) throw _Sw(0x6982);
    if (!fp.paired || fp.mask == 0) throw _Sw(0x6985);
    if (fp.tries <= 0) throw _Sw(0x6983);
    fp.tries--;
    if (fp.noSensor) return Bytes.concat([[0x10, 0x00], Uint8List(21), [0x91, 0xF0]]);
    if (fp.keyMismatch) throw _Sw(0x6982);
    if (fp._touch() != FakeTouch.match) {
      throw _Sw(fp.tries <= 0 ? 0x6983 : 0x63C0 | fp.tries);
    }
    fp.tries = fp.maxTries;
    return _sign(CardKeySlot.signature, data, viaFinger: true);
  }

  /// PSO:DECIPHER / INTERNAL AUTHENTICATE: PIN 82 hoặc vân tay, cùng chế độ với ký.
  Uint8List _viaFinger82(Uint8List Function() op) {
    final fp = fingerprint;
    if (fp == null || (fp.mode != 2 && verified82)) {
      if (!verified82) throw _Sw(0x6982);
      return op();
    }
    if (fp.mode == 0) throw _Sw(0x6982);
    if (!fp.paired || fp.mask == 0) throw _Sw(fp.mode == 2 ? 0x6985 : 0x6982);
    if (fp.tries <= 0) throw _Sw(0x6983);
    fp.tries--;
    if (fp.noSensor) return Bytes.concat([[0x10, 0x00], Uint8List(21), [0x91, 0xF0]]);
    if (fp.keyMismatch) throw _Sw(0x6982);
    if (fp._touch() != FakeTouch.match) {
      throw _Sw(fp.tries <= 0 ? 0x6983 : 0x63C0 | fp.tries);
    }
    fp.tries = fp.maxTries;
    return op();
  }

  Uint8List _sensor(FakeTouch t) => switch (t) {
        FakeTouch.noFinger => throw _Sw(0x6F02),
        FakeTouch.lowQuality => throw _Sw(0x6F03),
        _ => Uint8List(0),
      };

  Uint8List _enroll(int p1, int p2) {
    final fp = fingerprint;
    if (fp == null) throw _Sw(0x6D00);
    if (!verified81) throw _Sw(0x6982);
    switch (p1) {
      case 0x00:
        if (!fp.paired) throw _Sw(0x6985);
        if (p2 >= 1) throw _Sw(0x6A86); // một ngón, như FIDO2
        fp.mask &= ~(1 << p2);
        fp._slot = p2;
        fp._samples = 0;
        fp._stored = false;
        _sensor(fp._touch());
        fp._samples = 1;
        return _out(Uint8List.fromList([4 - fp._samples]));
      case 0x01:
        if (fp._slot == null || fp._stored) throw _Sw(0x6985);
        _sensor(fp._touch());
        fp._samples++;
        if (fp._samples == 4) fp._stored = true;
        return _out(Uint8List.fromList([4 - fp._samples]));
      case 0x02:
        if (!fp._stored) throw _Sw(0x6985);
        if (fp.keyMismatch || fp._touch() != FakeTouch.match) throw _Sw(0x6982);
        fp.mask |= 1 << fp._slot!;
        fp.tries = fp.maxTries;
        fp._slot = null;
        fp._stored = false;
        return _sw(0x9000);
      default:
        throw _Sw(0x6B00);
    }
  }

  Uint8List _delete(int p1, int p2) {
    final fp = fingerprint;
    if (fp == null) throw _Sw(0x6D00);
    if (p1 == 0x00) {
      if (!verified81) throw _Sw(0x6982);
      fp.mask &= ~(1 << p2);
    } else {
      if (!verified83) throw _Sw(0x6982);
      fp.mask = 0;
    }
    return _sw(0x9000);
  }

  /// Firmware giai đoạn 3: S-USB tự có khoá và tự ghi vào thẻ (cần PW3).
  Uint8List _pairWithDevice(int p1, int p2) {
    final fp = fingerprint;
    if (fp == null || !fp.deviceKeys) throw _Sw(0x6D00);
    if (p1 != 0 || p2 != 0) throw _Sw(0x6B00);
    if (!verified83) throw _Sw(0x6982);
    fp.paired = true;
    return _sw(0x9000);
  }

  Uint8List _pair(Uint8List data) {
    final fp = fingerprint;
    if (fp == null) throw _Sw(0x6D00);
    if (!verified83) throw _Sw(0x6982);
    if (data.length != 32) throw _Sw(0x6700);
    fp.paired = true;
    return _sw(0x9000);
  }

  Uint8List _putData(int tag, Uint8List data) {
    final fp = fingerprint;
    if (tag != 0x0110 || fp == null) throw _Sw(0x6A88);
    if (!verified83) throw _Sw(0x6982);
    if (data.length != 3 || data[0] > 2) throw _Sw(0x6A80); // byte 1 bị bỏ qua
    fp.mode = data[0];
    fp.maxTries = data[2];
    fp.tries = data[2];
    return _sw(0x9000);
  }

  Uint8List _verify(int ref, Uint8List data) {
    if (retries == 0) throw _Sw(0x6983);
    if (String.fromCharCodes(data) != pin) {
      retries--;
      if (ref == 0x81) verified81 = false;
      if (ref == 0x82) verified82 = false;
      throw _Sw(retries == 0 ? 0x6983 : 0x63C0 | retries);
    }
    retries = 3;
    if (ref == 0x81) verified81 = true;
    if (ref == 0x82) verified82 = true;
    return _sw(0x9000);
  }

  Uint8List _readKey(Uint8List data) {
    final slot = CardKeySlot.values.firstWhere((s) => s.crt == data[0]);
    final k = keys[slot];
    if (k == null) throw _Sw(0x6A88);
    final inner = switch (k) {
      FakeRsaKey(:final pub) => Bytes.concat([
          Tlv.encode(0x81, Bytes.bigIntToMinimalBytes(pub.modulus!)),
          Tlv.encode(0x82, Bytes.bigIntToMinimalBytes(pub.exponent!)),
        ]),
      FakeEcKey(:final pub) => Tlv.encode(0x86, pub.Q!.getEncoded(false)),
    };
    return _out(Tlv.encode(0x7F49, inner));
  }

  Uint8List _sign(CardKeySlot slot, Uint8List data, {bool viaFinger = false}) {
    final isSig = slot == CardKeySlot.signature;
    if (!viaFinger) {
      if (isSig ? !verified81 : !verified82) throw _Sw(0x6982);
      if (isSig && singleUseSigningPin) verified81 = false;
    }
    final k = keys[slot];
    if (k == null) throw _Sw(0x6A88);
    Uint8List sig;
    switch (k) {
      case FakeRsaKey(:final priv):
        final enc = PKCS1Encoding(RSAEngine())
          ..init(true, PrivateKeyParameter<RSAPrivateKey>(priv));
        sig = enc.process(data);
      case FakeEcKey(:final priv, :final curve, :final usage):
        if (usage != EcUsage.ecdsa) throw _Sw(0x6985);
        final signer = ECDSASigner()
          ..init(true, ParametersWithRandom(
              PrivateKeyParameter<ECPrivateKey>(priv), Bytes.secureRandom()));
        final s = signer.generateSignature(data) as ECSignature;
        sig = Bytes.concat([
          Bytes.bigIntToBytes(s.r, curve.fieldBytes),
          Bytes.bigIntToBytes(s.s, curve.fieldBytes),
        ]);
    }
    if (corruptSignatures) sig[sig.length ~/ 2] ^= 0x01;
    return _out(sig);
  }

  Uint8List _decipher(Uint8List data, {bool viaFinger = false}) {
    if (!viaFinger && !verified82) throw _Sw(0x6982);
    final k = keys[CardKeySlot.decryption];
    switch (k) {
      case FakeRsaKey(:final priv):
        if (data[0] != 0x00) throw _Sw(0x6A80);
        final dec = PKCS1Encoding(RSAEngine())
          ..init(false, PrivateKeyParameter<RSAPrivateKey>(priv));
        try {
          return _out(dec.process(data.sublist(1)));
        } catch (_) {
          throw _Sw(0x6A80);
        }
      case FakeEcKey(:final priv, :final curve):
        final a6 = Tlv.parseAll(data).single;
        if (a6.tag != 0xA6) throw _Sw(0x6A80);
        final point = a6.find(0x86)!.value;
        final q = curve.domain.curve.decodePoint(point)!;
        final agreement = ECDHBasicAgreement()..init(priv);
        final z = agreement.calculateAgreement(ECPublicKey(q, curve.domain));
        return _out(Bytes.bigIntToBytes(z, curve.fieldBytes));
      case null:
        throw _Sw(0x6A88);
    }
  }
}

class _Sw implements Exception {
  final int sw;
  _Sw(this.sw);
}
