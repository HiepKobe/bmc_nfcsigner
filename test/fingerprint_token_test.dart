import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:nfcsigner/nfcsigner.dart';
import 'package:nfcsigner/src/pdf/cms.dart';

import 'openpgp/fake_openpgp_card.dart';

/// PDF tối thiểu một trang (xref cổ điển).
Uint8List _minimalPdf() {
  const objs = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R >>',
    '<< /Length 0 >>\nstream\n\nendstream',
  ];
  final b = StringBuffer('%PDF-1.4\n');
  final offsets = <int>[];
  for (var i = 0; i < objs.length; i++) {
    offsets.add(b.length);
    b.write('${i + 1} 0 obj\n${objs[i]}\nendobj\n');
  }
  final xref = b.length;
  b.write('xref\n0 ${objs.length + 1}\n0000000000 65535 f\r\n');
  for (final o in offsets) {
    b.write('${o.toString().padLeft(10, '0')} 00000 n\r\n');
  }
  b.write('trailer\n<< /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n$xref\n%%EOF\n');
  return Uint8List.fromList(latin1.encode(b.toString()));
}

/// Chứng thư X.509 tối thiểu chứa [spki] (chữ ký của CA không được kiểm ở
/// đây, nên để giả). Chỉ dùng cho test.
Uint8List _certificateFor(Uint8List spki) {
  Uint8List name(String cn) => Der.seq([
        Der.set([
          Der.seq([Der.oid('2.5.4.3'), Der.tlv(0x0C, utf8.encode(cn))])
        ])
      ]);
  final sigAlg = Der.seq([Der.oid('1.2.840.113549.1.1.11'), Der.nullValue()]);
  final tbs = Der.seq([
    Der.explicit(0, Der.integer(2)),
    Der.integer(42),
    sigAlg,
    name('S-USB test CA'),
    Der.seq([Der.utcTime(DateTime.utc(2026)), Der.utcTime(DateTime.utc(2036))]),
    name('Nguyen Van A'),
    spki,
  ]);
  return Der.seq([tbs, sigAlg, Der.tlv(0x03, [0, 1, 2, 3])]);
}

Uint8List _digestInfo(List<int> data) => Uint8List.fromList([
      0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, //
      0x02, 0x01, 0x05, 0x00, 0x04, 0x20, ...sha256.convert(data).bytes,
    ]);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late FakeRsaKey rsaKey;
  late FakeEcKey ecKey;
  setUpAll(() {
    rsaKey = FakeRsaKey.generate(2048);
    ecKey = FakeEcKey.generate(CardCurve.p256, EcUsage.ecdsa);
  });

  /// Thẻ giả có applet vân tay, đã ghép cặp, đã đăng ký ngón ([enrolled]),
  /// kèm chứng thư khớp khoá ký.
  Future<FakeOpenPgpCard> fakeToken(FakeKey key,
      {bool enrolled = true, bool withCertificate = true, FakeFingerprint? fp}) async {
    final c = FakeOpenPgpCard(
      keys: {CardKeySlot.signature: key},
      fingerprint: fp ?? FakeFingerprint(mask: enrolled ? 1 : 0),
    );
    if (withCertificate) {
      final probe = await OpenPgpCard.connect(transport: c);
      final spki = (await probe.readPublicKey(CardKeySlot.signature)).spkiDer;
      await probe.close();
      c.closed = false;
      c.certificates[CardKeySlot.signature] = _certificateFor(spki);
    }
    c.log.clear();
    return c;
  }

  Future<FingerprintToken> open(FakeOpenPgpCard c, [List<FingerprintPrompt>? prompts]) async {
    final r = await FingerprintToken.open(transport: c, onFingerprint: prompts?.add);
    expect(r.isSuccess, isTrue, reason: r.message);
    return r.data!;
  }

  group('FingerprintToken: mở và quản lý', () {
    test('thẻ không có applet vân tay → appletNotSelected, kết nối được đóng', () async {
      final c = FakeOpenPgpCard(keys: {CardKeySlot.signature: rsaKey});
      final r = await FingerprintToken.open(transport: c);
      expect(r.isSuccess, isFalse);
      expect(r.status, CardStatus.appletNotSelected);
      expect(c.closed, isTrue);
    });

    test('xác nhận không khớp: ServiceResult.enrollStop báo bước dừng', () async {
      final c = await fakeToken(rsaKey, enrolled: false);
      c.fingerprint!.touches.addAll([
        for (var i = 0; i < 4; i++) FakeTouch.match,
        for (var i = 0; i < 3; i++) FakeTouch.noMatch,
      ]);
      final t = await open(c);
      final r = await t.enroll(pin: '123456');
      expect(r.fingerprintFailure, FingerprintFailure.noMatch);
      expect(r.enrollStop?.stage, FingerprintEnrollStage.confirm);
      expect(r.enrollStop?.sensorCode, isNull);
      await t.close();
    });

    test('trạng thái, đăng ký, đặt chính sách, xoá', () async {
      final c = await fakeToken(rsaKey, enrolled: false);
      final prompts = <FingerprintPrompt>[];
      final t = await open(c, prompts);
      expect(t.status.isEnrolled, isFalse);
      expect(t.status.paired, isTrue);

      final enrolled = await t.enroll(pin: '123456');
      expect(enrolled.isSuccess, isTrue, reason: enrolled.message);
      expect(enrolled.data!.isEnrolled, isTrue);
      expect(prompts.map((p) => p.step), contains(FingerprintStep.touchToConfirm));

      final policy =
          await t.setPolicy(adminPin: '12345678', mode: FingerprintMode.fingerOnly, maxTries: 3);
      expect(policy.data!.mode, FingerprintMode.fingerOnly);
      expect(policy.data!.maxTries, 3);

      final deleted = await t.deleteFingerprint(pin: '123456');
      expect(deleted.data!.isEnrolled, isFalse);
      await t.close();
      expect(c.closed, isTrue);
    });

    test('sai PIN quản trị → authError kèm số lần thử', () async {
      final c = await fakeToken(rsaKey);
      final t = await open(c);
      final r = await t.setPolicy(adminPin: '00000000', mode: FingerprintMode.pinOnly);
      expect(r.status, CardStatus.authError);
      expect(r.retriesLeft, isNotNull);
      await t.close();
    });
  });

  group('FingerprintToken: ký', () {
    test('ký DigestInfo bằng vân tay (RSA), chữ ký khớp chứng thư', () async {
      final c = await fakeToken(rsaKey);
      final prompts = <FingerprintPrompt>[];
      final t = await open(c, prompts);
      final di = _digestInfo(utf8.encode('Hợp đồng số 42'));
      final r = await t.sign(di);
      expect(r.isSuccess, isTrue, reason: r.message);
      expect(prompts.single.step, FingerprintStep.touchToSign);
      expect(
          SignatureVerifier.verify(
              certificate: r.data!.certificate, digestInfo: di, signature: r.data!.signature),
          isTrue);
      // ký bằng vân tay: không có VERIFY PIN nào được gửi
      expect(c.log.any((a) => a[1] == 0x20 && a[2] == 0x00), isFalse);
      await t.close();
    });

    test('chưa đăng ký vân tay → notEnrolled, không gửi lệnh ký', () async {
      final c = await fakeToken(rsaKey, enrolled: false);
      final t = await open(c);
      final r = await t.sign(_digestInfo([1, 2, 3]));
      expect(r.fingerprintFailure, FingerprintFailure.notEnrolled);
      expect(c.log.any((a) => a[1] == 0x2A), isFalse);
      await t.close();
    });

    test('vân tay không khớp → noMatch kèm số lần còn lại', () async {
      final c = await fakeToken(rsaKey);
      c.fingerprint!.touches.add(FakeTouch.noMatch);
      final t = await open(c);
      final r = await t.sign(_digestInfo([1, 2, 3]));
      expect(r.fingerprintFailure, FingerprintFailure.noMatch);
      expect(r.retriesLeft, 4);
      await t.close();
    });

    test('vân tay bị khoá → ký bằng PIN (đường lui)', () async {
      final c = await fakeToken(rsaKey, fp: FakeFingerprint(mask: 1, tries: 0));
      final t = await open(c);
      final di = _digestInfo([4, 5, 6]);
      expect((await t.sign(di)).fingerprintFailure, FingerprintFailure.blocked);
      final r = await t.sign(di, pin: '123456');
      expect(r.isSuccess, isTrue, reason: r.message);
      await t.close();
    });

    test('token chưa có chứng thư → báo trước khi bắt chạm cảm biến', () async {
      final c = await fakeToken(rsaKey, withCertificate: false);
      final prompts = <FingerprintPrompt>[];
      final t = await open(c, prompts);
      final r = await t.sign(_digestInfo([1]));
      expect(r.isSuccess, isFalse);
      expect(r.status, CardStatus.operationNotSupported);
      expect(prompts, isEmpty);
      await t.close();
    });

    for (final ec in [false, true]) {
      final kind = ec ? 'ECDSA P-256' : 'RSA';
      test('ký PDF bằng vân tay ($kind)', () async {
        final c = await fakeToken(ec ? ecKey : rsaKey);
        final t = await open(c);
        final pdf = _minimalPdf();
        final r = await t.signPdf(
          pdfBytes: pdf,
          reason: 'Duyệt',
          signatureConfig: const PdfSignatureConfig(signerName: 'Nguyen Van A'),
        );
        expect(r.isSuccess, isTrue, reason: r.message);
        final out = latin1.decode(r.data!);
        expect(out.startsWith(latin1.decode(pdf)), isTrue, reason: 'cập nhật tăng dần');
        expect(out, contains('/ByteRange'));
        expect(out, contains('/adbe.pkcs7.detached'));
        await t.close();
      });

      test('ký XML bằng vân tay ($kind)', () async {
        final c = await fakeToken(ec ? ecKey : rsaKey);
        final t = await open(c);
        final r = await t.signXml(xmlContent: '<HDon><DLHDon Id="d">x</DLHDon></HDon>');
        expect(r.isSuccess, isTrue, reason: r.message);
        expect(r.data, contains('SignatureValue'));
        expect(r.data, contains(ec ? 'ecdsa-sha256' : 'rsa-sha256'));
        await t.close();
      });
    }
  });
}
