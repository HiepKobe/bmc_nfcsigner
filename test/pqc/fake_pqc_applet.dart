import 'dart:typed_data';

import 'package:nfcsigner/nfcsigner.dart';

/// Giả lập applet PQC của firmware S-USB Pro (docs/PROTOCOL.md của
/// s_usb_pro_pqc). Trả chữ ký NIST có sẵn khi `mu` nhận được khớp `mu` của
/// vector, nên test cũng kiểm luôn cách host tính `mu`; có [signMu] thì ký thật.
class FakePqcApplet implements ApduTransport {
  static const aid = [0xF0, 0x42, 0x4D, 0x43, 0x50, 0x51, 0x43, 0x01];

  MlDsaParameterSet? parameterSet;
  Uint8List publicKey = Uint8List(0);

  /// mu (hex) → chữ ký.
  final Map<String, Uint8List> signatures = {};

  /// Ký thật trên `mu` (MlDsaTestSigner.signMu) khi không có vector khớp.
  Uint8List Function(Uint8List mu)? signMu;

  String pin = '123456';
  String adminPin = '12345678';
  int adminLeft = 3;

  /// SW của lệnh đăng ký ngón (9000 = thành công).
  int enrollSw = 0x9000;

  /// 3 byte chẩn đoán firmware mới gửi kèm lỗi đăng ký.
  List<int> enrollDiag = const [];
  int policy = 1;
  int fpMax = 5, fpLeft = 5, pinLeft = 3;
  bool enrolled = true;
  int signatureCount = 0;

  /// Kết quả của lần chạm kế tiếp: `true` khớp, `false` không khớp, `null`
  /// hết giờ chờ.
  bool? nextTouch = true;

  /// Applet có mặt hay không (firmware cũ: SELECT trả 6A82).
  bool present = true;

  /// Trả chữ ký hỏng để thử bước tự kiểm.
  bool corruptSignature = false;

  bool closed = false;
  bool _selected = false;
  bool _pw1Sign = false, _pw1Mgmt = false, _pw3 = false;
  Uint8List _out = Uint8List(0);
  int _outPos = 0;
  final List<String> log = [];

  /// Chứng thư đang lưu; `supportsCertificate = false` giả firmware cũ.
  Uint8List? certificate;
  bool supportsCertificate = true;
  List<int>? _certPut;

  void setKey(MlDsaParameterSet p, Uint8List pk) {
    parameterSet = p;
    publicKey = pk;
    signatures.clear();
    certificate = null;
  }

  void addVector(List<int> message, List<int> context, Uint8List signature) {
    final mu = MlDsa.messageRepresentative(
        MlDsa.publicKeyHash(publicKey), message,
        context: context);
    signatures[_hex(mu)] = signature;
  }

  static String _hex(List<int> b) =>
      b.map((e) => e.toRadixString(16).padLeft(2, '0')).join();

  @override
  String get description => 'fake PQC';

  @override
  bool get isContactless => false;

  @override
  Future<void> close({String? message}) async => closed = true;

  Uint8List _sw(int sw, [List<int> data = const []]) =>
      Uint8List.fromList([...data, sw >> 8, sw & 0xFF]);

  int _checkPin(List<int> data, int p2) {
    if (pinLeft == 0) return 0x6983;
    if (String.fromCharCodes(data) == pin) {
      pinLeft = 3;
      fpLeft = fpMax; // PIN đúng gỡ khoá vân tay (chính sách 01)
      if (p2 == 0x81) _pw1Sign = true;
      if (p2 == 0x82) _pw1Mgmt = true;
      return 0x9000;
    }
    pinLeft--;
    return pinLeft == 0 ? 0x6983 : 0x63C0 | pinLeft;
  }

  /// Firmware còn giữ quyền quản trị / quản lý ngón không.
  bool get hasElevatedRights => _pw1Mgmt || _pw3;

  Uint8List _pending() {
    final rem = _out.length - _outPos;
    final n = rem > 250 ? 250 : rem;
    final part = _out.sublist(_outPos, _outPos + n);
    _outPos += n;
    final left = rem - n;
    if (left == 0) return _sw(0x9000, part);
    return _sw(0x6100 | (left > 255 ? 0 : left), part);
  }

  Uint8List _sendOut(List<int> data) {
    _out = Uint8List.fromList(data);
    _outPos = 0;
    return _pending();
  }

  @override
  Future<Uint8List> transmit(Uint8List apdu) async {
    if (closed) throw StateError('đã đóng');
    final ins = apdu[1], p1 = apdu[2], p2 = apdu[3];
    var data = <int>[];
    if (apdu.length > 5) data = apdu.sublist(5, 5 + apdu[4]);
    log.add(_hex(apdu.sublist(0, 4)));

    if (ins == 0xA4) {
      _selected = present && data.length == aid.length && _hex(data) == _hex(aid);
      _pw1Sign = _pw1Mgmt = _pw3 = false;
      if (!_selected) return _sw(0x6A82);
      return _sw(0x9000, [1, 7, parameterSet?.id ?? 0]);
    }
    if (!_selected) return _sw(0x6D00);
    if (ins != 0xD8) _certPut = null;
    switch (ins) {
      case 0xC0:
        return _pending();
      case 0x10:
        return _sw(0x9000, [
          1, parameterSet?.id ?? 0, policy, fpMax, fpLeft, pinLeft, adminLeft, //
          enrolled ? 1 : 0,
          (signatureCount >> 24) & 0xFF, (signatureCount >> 16) & 0xFF,
          (signatureCount >> 8) & 0xFF, signatureCount & 0xFF,
          0, 0, 0x60, 0,
        ]);
      case 0x20:
        if (p2 == 0x83) {
          if (adminLeft == 0) return _sw(0x6983);
          _pw3 = String.fromCharCodes(data) == adminPin;
          if (_pw3) {
            adminLeft = 3;
            return _sw(0x9000);
          }
          adminLeft--;
          return _sw(adminLeft == 0 ? 0x6983 : 0x63C0 | adminLeft);
        }
        if (p2 != 0x81 && p2 != 0x82) return _sw(0x6A86);
        return _sw(_checkPin(data, p2));
      case 0x24:
        final old = data.sublist(1, 1 + data[0]);
        final neu = data.sublist(1 + data[0]);
        if (p2 == 0x81) {
          final r = _checkPin(old, 0);
          if (r != 0x9000) return _sw(r);
          if (neu.length < 6 || neu.length > 32) return _sw(0x6A80);
          pin = String.fromCharCodes(neu);
          return _sw(0x9000);
        }
        if (String.fromCharCodes(old) != adminPin) {
          adminLeft--;
          return _sw(0x63C0 | adminLeft);
        }
        if (neu.length < 8 || neu.length > 32) return _sw(0x6A80);
        adminPin = String.fromCharCodes(neu);
        return _sw(0x9000);
      case 0x2C:
        if (!_pw3) return _sw(0x6982);
        if (data.length < 6) return _sw(0x6A80);
        pin = String.fromCharCodes(data);
        pinLeft = 3;
        return _sw(0x9000);
      case 0xE1:
        if (!(_pw1Mgmt || _pw1Sign)) return _sw(0x6982);
        enrolled = false;
        if (enrollSw != 0x9000) return _sw(enrollSw, enrollDiag);
        enrolled = true;
        return _sw(0x9000);
      case 0xE3:
        if (!(_pw1Mgmt || _pw1Sign || _pw3)) return _sw(0x6982);
        enrolled = false;
        return _sw(0x9000);
      case 0xCA:
        if (!supportsCertificate) return _sw(0x6D00);
        if (p1 != 0 || p2 != 0) return _sw(0x6A86);
        if (certificate == null) return _sw(0x6A88);
        return _sendOut(certificate!);
      case 0xD8:
        if (!supportsCertificate) return _sw(0x6D00);
        if (!_pw3) return _sw(0x6982);
        if (_certPut == null && data.isEmpty && apdu[0] & 0x10 == 0) {
          certificate = null;
          return _sw(0x9000);
        }
        if (parameterSet == null) return _sw(0x6985);
        if (_certPut == null) certificate = null;
        final buf = (_certPut ??= [])..addAll(data);
        if (buf.length > 12288) {
          _certPut = null;
          return _sw(0x6700);
        }
        if (apdu[0] & 0x10 != 0) return _sw(0x9000);
        _certPut = null;
        if (!_hex(buf).contains(_hex(publicKey))) return _sw(0x6A80);
        certificate = Uint8List.fromList(buf);
        return _sw(0x9000);
      case 0xDA:
        if (!_pw3) return _sw(0x6982);
        if (data.length != 2 || data[0] > 2 || data[1] < 1 || data[1] > 15) {
          return _sw(0x6A80);
        }
        policy = data[0];
        fpMax = fpLeft = data[1];
        return _sw(0x9000);
      case 0x48:
        if (parameterSet == null) return _sw(0x6985);
        if (p1 == 0) return _sendOut([parameterSet!.id, ...publicKey]);
        if (p1 == 1) return _sendOut(MlDsa.publicKeyHash(publicKey));
        return _sw(0x6A86);
      case 0x2A:
        if (parameterSet == null) return _sw(0x6985);
        if (p1 != 0 || data.length != 64) return _sw(0x6700);
        final int auth;
        if (policy == 0) {
          auth = _pw1Sign ? 0x9000 : 0x6982;
        } else if (policy == 1 && _pw1Sign) {
          auth = 0x9000;
        } else if (!enrolled) {
          auth = 0x6985;
        } else if (fpLeft == 0) {
          auth = policy == 2 ? 0x6983 : 0x6982;
        } else {
          fpLeft--;
          if (nextTouch == true) {
            fpLeft = fpMax;
            auth = 0x9000;
          } else if (nextTouch == null) {
            auth = 0x6F05;
          } else {
            auth = fpLeft == 0 ? 0x6983 : 0x63C0 | fpLeft;
          }
        }
        _pw1Sign = false;
        if (auth != 0x9000) return _sw(auth);
        signatureCount++;
        var sig = signatures[_hex(data)] ??
            signMu?.call(Uint8List.fromList(data)) ??
            Uint8List(parameterSet!.signatureLength);
        if (corruptSignature) {
          sig = Uint8List.fromList(sig)..[40] ^= 1;
        }
        return _sendOut(sig);
    }
    return _sw(0x6D00);
  }
}
