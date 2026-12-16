import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:nfcsigner/nfcsigner.dart';

import 'fake_openpgp_card.dart';

Matcher throwsFinger(FingerprintFailure f) => throwsA(isA<PgpCardException>()
    .having((e) => e.fingerprint, 'fingerprint', f));

bool _sentIns(FakeOpenPgpCard c, int ins, {int? p2}) =>
    c.log.any((a) => a[1] == ins && (p2 == null || a[3] == p2));

void main() {
  late FakeRsaKey sigKey;
  setUpAll(() => sigKey = FakeRsaKey.generate(2048));

  FakeOpenPgpCard card({FakeFingerprint? fp}) =>
      FakeOpenPgpCard(keys: {CardKeySlot.signature: sigKey}, fingerprint: fp);

  Future<OpenPgpCard> open(FakeOpenPgpCard c, {List<FingerprintPrompt>? prompts}) =>
      OpenPgpCard.connect(
        transport: c,
        aid: OpenPgpCard.bmcFingerprintAid,
        onFingerprint: prompts?.add,
      );

  final msg = utf8.encode('Hợp đồng số 42');

  group('Applet OpenPGP thường (không có vân tay)', () {
    test('không có trạng thái vân tay, ký vẫn cần PIN như cũ', () async {
      final c = card();
      final pgp = await OpenPgpCard.connect(transport: c);
      expect(pgp.fingerprintStatus, isNull);
      // applet cũ nhận đúng chuỗi lệnh như trước: không có GET DATA 0111
      expect(c.log.any((a) => a[1] == 0xCA && a[2] == 0x01 && a[3] == 0x11), isFalse);
      await expectLater(pgp.sign(msg),
          throwsA(isA<PgpCardException>().having((e) => e.fingerprint, 'fp', isNull)));
      await pgp.verifyPin('123456');
      expect(await pgp.sign(msg), hasLength(256));
      await pgp.close();
    });

    test('các lệnh vân tay báo rõ là applet không hỗ trợ', () async {
      final c = card();
      final pgp = await OpenPgpCard.connect(transport: c);
      final sent = c.log.length;
      await expectLater(pgp.enrollFingerprint(pin: '123456'),
          throwsA(isA<PgpCardException>()
              .having((e) => e.status, 'status', CardStatus.operationNotSupported)));
      await expectLater(pgp.signWithFingerprint(msg),
          throwsA(isA<PgpCardException>()
              .having((e) => e.status, 'status', CardStatus.operationNotSupported)));
      expect(c.log.length, sent);
      await pgp.close();
    });
  });

  group('Ký bằng vân tay', () {
    test('đọc trạng thái lúc kết nối', () async {
      final pgp = await open(card(fp: FakeFingerprint(mask: 0x01)));
      final fp = pgp.fingerprintStatus!;
      expect(fp.signMode, FingerprintMode.pinOrFinger);
      expect(fp.mode, FingerprintMode.pinOrFinger);
      expect(fp.enrolledSlots, [0]);
      expect(fp.slotCount, 1); // một ngón, như FIDO2
      expect(fp.triesLeft, 5);
      expect(fp.canSignWithFinger, isTrue);
      expect(fp.canUseFinger, isTrue);
      expect(fp.firstFreeSlot, isNull);
      expect(pgp.info.specVersion, '1.0');
      expect(pgp.info.manufacturer, 0x424D);
      expect(pgp.info.serial, 'DEADBEEF');
      await pgp.close();
    });

    test('không PIN: nhắc chạm, ký, chữ ký đúng, không gửi VERIFY', () async {
      final c = card(fp: FakeFingerprint(mask: 0x01));
      final prompts = <FingerprintPrompt>[];
      final pgp = await open(c, prompts: prompts);
      final sig = await pgp.signWithFingerprint(msg); // verifyResult mặc định kiểm bằng khoá công khai
      expect(sig, hasLength(256));
      expect(prompts.map((p) => p.step), [FingerprintStep.touchToSign]);
      expect(_sentIns(c, 0x20, p2: 0x81), isFalse);
      await pgp.close();
    });

    test('sign() trên applet mới vẫn là ký bằng PIN, không nhắc chạm', () async {
      final c = card(fp: FakeFingerprint(mask: 0x01));
      final prompts = <FingerprintPrompt>[];
      final pgp = await open(c, prompts: prompts);
      await expectLater(pgp.sign(msg), throwsA(isA<PgpCardException>()
          .having((e) => e.status, 'status', CardStatus.authError)
          .having((e) => e.fingerprint, 'fp', isNull)));
      await pgp.verifyPin('123456', scope: PinScope.signing);
      await pgp.sign(msg);
      expect(prompts, isEmpty);
      await pgp.close();
    });

    test('signWithFingerprint huỷ PIN đang xác thực để chắc chắn dùng vân tay', () async {
      final fp = FakeFingerprint(mask: 0x01)..touches.add(FakeTouch.noMatch);
      final c = card(fp: fp);
      final pgp = await open(c);
      await pgp.verifyPin('123456', scope: PinScope.signing);
      // ngón sai phải bị từ chối, dù PIN đang mở khoá ký
      await expectLater(pgp.signWithFingerprint(msg), throwsFinger(FingerprintFailure.noMatch));
      expect(c.log.any((a) => a[1] == 0x20 && a[2] == 0xFF && a[3] == 0x81), isTrue);
      await pgp.close();
    });

    test('không khớp: noMatch, còn số lần, trạng thái cập nhật', () async {
      final fp = FakeFingerprint(mask: 0x01)..touches.add(FakeTouch.noMatch);
      final pgp = await open(card(fp: fp));
      await expectLater(pgp.signWithFingerprint(msg), throwsA(isA<PgpCardException>()
          .having((e) => e.fingerprint, 'fp', FingerprintFailure.noMatch)
          .having((e) => e.retriesLeft, 'left', 4)));
      expect(pgp.fingerprintStatus!.triesLeft, 4);
      expect(await pgp.signWithFingerprint(msg), hasLength(256)); // lần sau khớp
      expect(pgp.fingerprintStatus!.triesLeft, 5);
      await pgp.close();
    });

    test('hết lượt: blocked; nhập PIN mở lại (chế độ PIN-hoặc-vân-tay)', () async {
      final fp = FakeFingerprint(mask: 0x01, maxTries: 2)
        ..touches.addAll([FakeTouch.noMatch, FakeTouch.noMatch]);
      final c = card(fp: fp);
      final pgp = await open(c);
      await expectLater(pgp.signWithFingerprint(msg), throwsFinger(FingerprintFailure.noMatch));
      await expectLater(pgp.signWithFingerprint(msg), throwsFinger(FingerprintFailure.blocked));
      expect(pgp.fingerprintStatus!.isBlocked, isTrue);
      // bị khoá: thư viện không gửi lệnh ký nữa, nói rõ lý do
      final before = c.log.length;
      await expectLater(pgp.signWithFingerprint(msg), throwsFinger(FingerprintFailure.blocked));
      expect(c.log.length, before);
      await pgp.verifyPin('123456', scope: PinScope.signing);
      await pgp.sign(msg);
      expect((await pgp.readFingerprintStatus())!.triesLeft, 2);
      await pgp.close();
    });

    test('chưa đăng ký: báo notEnrolled, không gửi lệnh ký', () async {
      final c = card(fp: FakeFingerprint());
      final pgp = await open(c);
      await expectLater(pgp.signWithFingerprint(msg), throwsFinger(FingerprintFailure.notEnrolled));
      expect(_sentIns(c, 0x2A), isFalse);
      await pgp.close();
    });

    test('chưa đăng ký ở chế độ chỉ-vân-tay: notEnrolled', () async {
      final pgp = await open(card(fp: FakeFingerprint(mode: 2)));
      await expectLater(pgp.signWithFingerprint(msg), throwsFinger(FingerprintFailure.notEnrolled));
      await pgp.close();
    });

    test('chế độ chỉ-PIN: signWithFingerprint báo trước, không tốn lượt', () async {
      final c = card(fp: FakeFingerprint(mode: 0, mask: 1));
      final pgp = await open(c);
      await expectLater(pgp.signWithFingerprint(msg), throwsA(isA<PgpCardException>()
          .having((e) => e.status, 'status', CardStatus.operationNotSupported)));
      expect(_sentIns(c, 0x2A), isFalse);
      await pgp.close();
    });

    test('đầu đọc không có cảm biến (91F0 tới host): noSensor', () async {
      final fp = FakeFingerprint(mask: 1)..noSensor = true;
      final pgp = await open(card(fp: fp));
      await expectLater(pgp.signWithFingerprint(msg), throwsFinger(FingerprintFailure.noSensor));
      await pgp.close();
    });

    test('khoá ghép cặp lệch (MAC sai): notPaired', () async {
      final fp = FakeFingerprint(mask: 1)..keyMismatch = true;
      final pgp = await open(card(fp: fp));
      await expectLater(pgp.signWithFingerprint(msg), throwsFinger(FingerprintFailure.notPaired));
      await pgp.close();
    });
  });

  group('Đăng ký vân tay khi ký (D6)', () {
    test('lần đầu: PIN → 4 mẫu → xác nhận → ký bằng vân tay', () async {
      final c = card(fp: FakeFingerprint());
      final prompts = <FingerprintPrompt>[];
      final pgp = await open(c, prompts: prompts);

      await expectLater(pgp.signWithFingerprint(msg), throwsFinger(FingerprintFailure.notEnrolled));
      final st = await pgp.enrollFingerprint(pin: '123456');
      expect(st.enrolledSlots, [0]);
      expect(prompts.map((p) => '${p.step.name}${p.sample}').toList(), [
        'touchSample1', 'touchSample2', 'touchSample3', 'touchSample4', 'touchToConfirm0',
      ]);
      prompts.clear();
      // chữ ký đầu dùng PIN vừa nhập (thẻ PIN-một-chữ-ký), bằng sign() như cũ
      await pgp.sign(msg);
      expect(prompts, isEmpty);
      // từ lần sau: vân tay
      await pgp.signWithFingerprint(msg);
      expect(prompts.single.step, FingerprintStep.touchToSign);
      await pgp.close();
    });

    test('đăng ký lại thay ngón cũ ở khe 0; khe khác bị từ chối', () async {
      final pgp = await open(card(fp: FakeFingerprint(mask: 0x01)));
      final st = await pgp.enrollFingerprint(pin: '123456');
      expect(st.enrolledSlots, [0]);
      await expectLater(pgp.enrollFingerprint(pin: '123456', slot: 1),
          throwsA(isA<ArgumentError>()));
      await pgp.close();
    });

    test('một lần chạm hỏng được thử lại cùng mẫu', () async {
      final fp = FakeFingerprint()
        ..touches.addAll([FakeTouch.match, FakeTouch.noFinger, FakeTouch.match]);
      final prompts = <FingerprintPrompt>[];
      final pgp = await open(card(fp: fp), prompts: prompts);
      await pgp.enrollFingerprint(pin: '123456');
      expect(prompts.map((p) => '${p.step.name}${p.sample}').take(4).toList(),
          ['touchSample1', 'touchSample2', 'retrySample2', 'touchSample3']);
      await pgp.close();
    });

    test('hỏng quá số lần: sensorError', () async {
      final fp = FakeFingerprint()
        ..touches.addAll([FakeTouch.lowQuality, FakeTouch.lowQuality, FakeTouch.lowQuality]);
      final pgp = await open(card(fp: fp));
      await expectLater(pgp.enrollFingerprint(pin: '123456'),
          throwsA(isA<PgpCardException>()
              .having((e) => e.fingerprint, 'fp', FingerprintFailure.sensorError)
              .having((e) => e.enrollStop?.stage, 'stage',
                  FingerprintEnrollStage.captureSample)
              .having((e) => e.enrollStop?.sample, 'sample', 1)));
      await pgp.close();
    });

    test('chạm xác nhận sai ngón: thử lại, rồi noMatch', () async {
      final fp = FakeFingerprint()
        ..touches.addAll([for (var i = 0; i < 4; i++) FakeTouch.match,
          FakeTouch.noMatch, FakeTouch.noMatch, FakeTouch.noMatch]);
      final pgp = await open(card(fp: fp));
      await expectLater(pgp.enrollFingerprint(pin: '123456'),
          throwsFinger(FingerprintFailure.noMatch));
      expect(pgp.fingerprintStatus!.isEnrolled, isFalse);
      await pgp.close();
    });

    test('sai PIN: không gửi lệnh đăng ký', () async {
      final c = card(fp: FakeFingerprint());
      final pgp = await open(c);
      await expectLater(pgp.enrollFingerprint(pin: '000000'),
          throwsA(isA<PgpCardException>().having((e) => e.retriesLeft, 'left', 2)));
      expect(_sentIns(c, 0xE1), isFalse);
      await pgp.close();
    });

    test('chưa ghép cặp: notPaired, không hỏi PIN', () async {
      final c = card(fp: FakeFingerprint(paired: false));
      final pgp = await open(c);
      await expectLater(pgp.enrollFingerprint(pin: '123456'),
          throwsFinger(FingerprintFailure.notPaired));
      expect(_sentIns(c, 0x20), isFalse);
      await pgp.close();
    });

    test('xoá ngón của mình bằng PIN', () async {
      final pgp = await open(card(fp: FakeFingerprint(mask: 0x01)));
      final st = await pgp.deleteFingerprint(pin: '123456', slot: 0);
      expect(st.enrolledSlots, isEmpty);
      await pgp.close();
    });
  });

  group('Giải mã / xác thực bằng vân tay (cùng ngón, cùng chế độ)', () {
    late FakeRsaKey decKey, autKey;
    setUpAll(() {
      decKey = FakeRsaKey.generate(2048);
      autKey = FakeRsaKey.generate(2048);
    });
    FakeOpenPgpCard card3(FakeFingerprint fp) => FakeOpenPgpCard(keys: {
          CardKeySlot.signature: sigKey,
          CardKeySlot.decryption: decKey,
          CardKeySlot.authentication: autKey,
        }, fingerprint: fp);

    test('unwrapKeyWithFingerprint: không PIN, nhắc chạm để giải mã', () async {
      final c = card3(FakeFingerprint(mask: 1));
      final prompts = <FingerprintPrompt>[];
      final pgp = await open(c, prompts: prompts);
      final pub = await pgp.readPublicKey(CardKeySlot.decryption);
      final key = Uint8List.fromList(List.generate(32, (i) => i));
      final blob = KeyWrap.wrap(pub, key, context: 'test/files');
      expect(await pgp.unwrapKeyWithFingerprint(blob, context: 'test/files'), key);
      expect(prompts.single.step, FingerprintStep.touchToDecrypt);
      expect(_sentIns(c, 0x20, p2: 0x82), isFalse);
      // hàm cũ vẫn đòi PIN như trước
      await expectLater(pgp.unwrapKey(blob, context: 'test/files'),
          throwsA(isA<PgpCardException>()
              .having((e) => e.status, 'status', CardStatus.authError)));
      await pgp.close();
    });

    test('authenticateWithFingerprint: chữ ký AUT đúng', () async {
      final prompts = <FingerprintPrompt>[];
      final pgp = await open(card3(FakeFingerprint(mask: 1)), prompts: prompts);
      final digest = HashAlgorithm.sha256.hash(utf8.encode('ssh challenge'));
      expect(await pgp.authenticateWithFingerprint(digest), hasLength(256));
      expect(prompts.single.step, FingerprintStep.touchToAuthenticate);
      await pgp.close();
    });

    test('sai ngón khi giải mã: noMatch, trừ lượt chung với ký', () async {
      final fp = FakeFingerprint(mask: 1)..touches.add(FakeTouch.noMatch);
      final pgp = await open(card3(fp));
      final pub = await pgp.readPublicKey(CardKeySlot.decryption);
      final blob = KeyWrap.wrap(pub, Uint8List(32), context: 'x');
      await expectLater(pgp.unwrapKeyWithFingerprint(blob, context: 'x'),
          throwsA(isA<PgpCardException>()
              .having((e) => e.fingerprint, 'fp', FingerprintFailure.noMatch)
              .having((e) => e.retriesLeft, 'left', 4)));
      await pgp.close();
    });

    test('chế độ chỉ PIN: báo trước, không gửi lệnh', () async {
      final c = card3(FakeFingerprint(mode: 0, mask: 1));
      final pgp = await open(c);
      final digest = HashAlgorithm.sha256.hash(utf8.encode('x'));
      await expectLater(pgp.authenticateWithFingerprint(digest),
          throwsA(isA<PgpCardException>()
              .having((e) => e.status, 'status', CardStatus.operationNotSupported)));
      expect(_sentIns(c, 0x88), isFalse);
      await pgp.close();
    });
  });

  group('Quản trị', () {
    test('đặt chính sách chỉ-vân-tay, admin PIN bị huỷ ngay sau đó', () async {
      final c = card(fp: FakeFingerprint(mask: 1));
      final pgp = await open(c);
      final st = await pgp.setFingerprintPolicy(
          adminPin: '12345678', signMode: FingerprintMode.fingerOnly, maxTries: 3);
      expect(st.signMode, FingerprintMode.fingerOnly);
      expect(st.maxTries, 3);
      expect(c.verified83, isFalse);
      await pgp.close();
    });

    test('ghép cặp với S-USB: cần PIN quản trị, không gửi khoá qua máy tính', () async {
      final c = card(fp: FakeFingerprint(paired: false));
      final pgp = await open(c);
      await expectLater(pgp.pairWithDevice(adminPin: '11111111'), throwsA(isA<PgpCardException>()));
      final st = await pgp.pairWithDevice(adminPin: '12345678');
      expect(st.paired, isTrue);
      expect(c.log.any((a) => a[1] == 0xE2), isFalse);
      expect(c.verified83, isFalse);
      // khoá do máy tính đưa vào bị firmware phát hành từ chối
      await expectLater(
          pgp.pairFingerprintSensor(adminPin: '12345678', key: Uint8List(32)),
          throwsA(isA<PgpCardException>()));
      await pgp.close();
    });

    test('đầu đọc không phải S-USB giai đoạn 3: noSensor', () async {
      final c = card(fp: FakeFingerprint(paired: false)..deviceKeys = false);
      final pgp = await open(c);
      await expectLater(pgp.pairWithDevice(adminPin: '12345678'),
          throwsFinger(FingerprintFailure.noSensor));
      await pgp.close();
    });

    test('ghép cặp và xoá mọi ngón cần PIN quản trị', () async {
      final c = card(fp: FakeFingerprint(paired: false, mask: 0x05)..deviceKeys = false);
      final pgp = await open(c);
      await expectLater(
          pgp.pairFingerprintSensor(adminPin: '11111111', key: Uint8List(32)),
          throwsA(isA<PgpCardException>()));
      expect((await pgp.pairFingerprintSensor(
              adminPin: '12345678', key: Uint8List(32)))
          .paired, isTrue);
      expect((await pgp.deleteAllFingerprints(adminPin: '12345678')).enrolledSlots,
          isEmpty);
      expect(c.verified83, isFalse);
      await pgp.close();
    });
  });
}
