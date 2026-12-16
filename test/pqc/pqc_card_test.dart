import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:nfcsigner/nfcsigner.dart';

import 'fake_pqc_applet.dart';
import 'mldsa_test.dart' show unhex;

class _Vector {
  final MlDsaParameterSet p;
  final Uint8List pk, message, context, signature;
  _Vector(this.p, Map t)
      : pk = unhex(t['pk'] as String),
        message = unhex(t['message'] as String),
        context = unhex((t['context'] ?? '') as String),
        signature = unhex(t['signature'] as String);
}

void main() {
  final groups = (jsonDecode(
          File('test/pqc/vectors/sigGen.json').readAsStringSync())
      as Map)['testGroups'] as List;
  final vectors = <MlDsaParameterSet, _Vector>{};
  for (final g in groups) {
    final p = MlDsaParameterSet.values
        .firstWhere((e) => e.label == g['parameterSet']);
    vectors[p] = _Vector(p, (g['tests'] as List).first as Map);
  }

  late FakePqcApplet fake;
  late List<FingerprintPrompt> prompts;

  Future<PqcCard> connect(MlDsaParameterSet? p) {
    fake = FakePqcApplet();
    prompts = [];
    if (p != null) {
      final v = vectors[p]!;
      fake.setKey(p, v.pk);
      fake.addVector(v.message, v.context, v.signature);
    }
    return PqcCard.connect(transport: fake, onFingerprint: prompts.add);
  }

  test('có vector cho cả ba bộ tham số', () {
    expect(vectors.keys.toSet(), MlDsaParameterSet.values.toSet());
  });

  for (final p in MlDsaParameterSet.values) {
    group(p.label, () {
      test('getPublicKey trả đúng khoá, SPKI đúng định dạng', () async {
        final card = await connect(p);
        expect(card.parameterSet, p);
        expect(card.supportedParameterSets, MlDsaParameterSet.values);
        final key = await card.getPublicKey();
        expect(key.parameterSet, p);
        expect(key.bytes, vectors[p]!.pk);
        final spki = key.spki;
        expect(spki.length, p.publicKeyLength + 22);
        expect(spki.sublist(0, 2), [0x30, 0x82]);
        expect((spki[2] << 8) | spki[3], spki.length - 4);
        expect(spki.sublist(6, 17),
            [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
             0x11 + MlDsaParameterSet.values.indexOf(p)]);
        expect(spki.sublist(22), key.bytes);
        // Lần hai lấy từ bộ nhớ, không gửi lại lệnh.
        final n = fake.log.length;
        await card.getPublicKey();
        expect(fake.log.length, n);
        await card.close();
        expect(fake.closed, isTrue);
      });

      test('ký bằng vân tay: một lần chạm, chữ ký kiểm được', () async {
        final card = await connect(p);
        final v = vectors[p]!;
        final sig =
            await card.signWithFingerprint(v.message, context: v.context);
        expect(sig, v.signature);
        expect(prompts.map((e) => e.step), [FingerprintStep.touchToSign]);
        final key = await card.getPublicKey();
        expect(key.verify(v.message, sig, context: v.context), isTrue);
        expect(key.verify(v.message, sig), isFalse); // sai context
        expect((await card.readStatus()).signatureCount, 1);
      });

      test('ký bằng PIN, không nhắc chạm', () async {
        final card = await connect(p);
        final v = vectors[p]!;
        final sig =
            await card.sign(v.message, pin: '123456', context: v.context);
        expect(sig, v.signature);
        expect(prompts, isEmpty);
      });
    });
  }

  const p87 = MlDsaParameterSet.mlDsa87;

  test('không tự kiểm thì chỉ đọc tr (64 byte), không đọc cả khoá', () async {
    final card = await connect(p87);
    final v = vectors[p87]!;
    final sig = await card.signWithFingerprint(v.message,
        context: v.context, verifyResult: false);
    expect(sig, v.signature);
    expect(fake.log.where((l) => l == '80480000'), isEmpty);
    expect(fake.log.where((l) => l == '80480100'), hasLength(1));
  });

  test('signMu ký trên mu tính sẵn', () async {
    final card = await connect(p87);
    final v = vectors[p87]!;
    final mu = MlDsa.messageRepresentative(MlDsa.publicKeyHash(v.pk), v.message,
        context: v.context);
    expect(await card.signMuWithFingerprint(mu), v.signature);
    expect(await card.signMu(mu, pin: '123456'), v.signature);
    await expectLater(card.signMuWithFingerprint(Uint8List(32)),
        throwsA(isA<PgpCardException>()
            .having((e) => e.status, 'status', CardStatus.invalidParameters)));
  });

  test('chữ ký hỏng bị bước tự kiểm chặn', () async {
    final card = await connect(p87);
    final v = vectors[p87]!;
    fake.corruptSignature = true;
    await expectLater(
        card.signWithFingerprint(v.message, context: v.context),
        throwsA(isA<PgpCardException>()
            .having((e) => e.status, 'status', CardStatus.integrityError)));
  });

  test('vân tay không khớp báo số lượt còn; hết lượt thì khoá', () async {
    final card = await connect(p87);
    final v = vectors[p87]!;
    fake
      ..fpMax = 2
      ..fpLeft = 2
      ..nextTouch = false;
    await expectLater(
        card.signWithFingerprint(v.message, context: v.context),
        throwsA(isA<PgpCardException>()
            .having((e) => e.fingerprint, 'fp', FingerprintFailure.noMatch)
            .having((e) => e.retriesLeft, 'left', 1)));
    await expectLater(
        card.signWithFingerprint(v.message, context: v.context),
        throwsA(isA<PgpCardException>()
            .having((e) => e.fingerprint, 'fp', FingerprintFailure.blocked)));
    // Đã khoá: không nhắc chạm nữa, báo ngay.
    prompts.clear();
    await expectLater(
        card.signWithFingerprint(v.message, context: v.context),
        throwsA(isA<PgpCardException>()
            .having((e) => e.fingerprint, 'fp', FingerprintFailure.blocked)
            .having((e) => e.retriesLeft, 'left', 0)));
    expect(prompts, isEmpty);
    // Chế độ "PIN hoặc vân tay": ký bằng PIN vẫn được và gỡ khoá vân tay.
    expect(await card.sign(v.message, pin: '123456', context: v.context),
        v.signature);
    fake.nextTouch = true;
    expect(await card.signWithFingerprint(v.message, context: v.context),
        v.signature);
  });

  test('hết giờ chờ chạm vẫn mất một lượt', () async {
    final card = await connect(p87);
    fake.nextTouch = null;
    await expectLater(
        card.signWithFingerprint([1, 2, 3]),
        throwsA(isA<PgpCardException>()
            .having((e) => e.sw, 'sw', 0x6F05)
            .having((e) => e.fingerprint, 'fp', FingerprintFailure.noMatch)
            .having((e) => e.retriesLeft, 'left', 4)));
  });

  test('chưa đăng ký ngón', () async {
    final card = await connect(p87);
    fake.enrolled = false;
    final st = await card.readStatus();
    expect(st.canSignWithFinger, isFalse);
    expect(st.canSignWithPin, isTrue);
    await expectLater(
        card.signWithFingerprint([1]),
        throwsA(isA<PgpCardException>().having(
            (e) => e.fingerprint, 'fp', FingerprintFailure.notEnrolled)));
    expect(prompts, isEmpty);
  });

  test('sai PIN báo số lượt còn, PIN chỉ dùng cho một chữ ký', () async {
    final card = await connect(p87);
    final v = vectors[p87]!;
    fake.policy = 0;
    await expectLater(
        card.sign(v.message, pin: '000000', context: v.context),
        throwsA(isA<PgpCardException>()
            .having((e) => e.status, 'status', CardStatus.authError)
            .having((e) => e.retriesLeft, 'left', 2)));
    expect(await card.sign(v.message, pin: '123456', context: v.context),
        v.signature);
    // Chế độ chỉ PIN: vân tay bị từ chối ngay ở máy.
    await expectLater(card.signWithFingerprint(v.message),
        throwsA(isA<PgpCardException>()));
    expect(prompts, isEmpty);
    expect(fake.signatureCount, 1);
  });

  test('chế độ chỉ vân tay từ chối PIN mà không gửi PIN xuống', () async {
    final card = await connect(p87);
    fake.policy = 2;
    await expectLater(card.sign([1], pin: '123456'),
        throwsA(isA<PgpCardException>()));
    expect(fake.log.where((l) => l.startsWith('0020')), isEmpty);
  });

  test('chưa có khoá', () async {
    final card = await connect(null);
    expect(card.parameterSet, isNull);
    expect((await card.readStatus()).hasKey, isFalse);
    for (final f in [
      () => card.getPublicKey(),
      () => card.signWithFingerprint([1]),
      () => card.sign([1], pin: '123456'),
    ]) {
      await expectLater(
          f(),
          throwsA(isA<PgpCardException>()
              .having((e) => e.sw, 'sw', 0x6985)
              .having((e) => e.status, 'status',
                  CardStatus.operationNotSupported)));
    }
  });

  test('firmware không có applet PQC', () async {
    final t = FakePqcApplet()..present = false;
    await expectLater(
        PqcCard.connect(transport: t),
        throwsA(isA<PgpCardException>().having(
            (e) => e.status, 'status', CardStatus.appletNotSelected)));
    expect(t.closed, isTrue);
  });

  test('context quá 255 byte bị từ chối', () async {
    final card = await connect(p87);
    await expectLater(
        card.signWithFingerprint([1], context: Uint8List(256)),
        throwsA(isA<PgpCardException>()
            .having((e) => e.status, 'status', CardStatus.invalidParameters)));
  });

  test('sau close mọi lệnh đều lỗi', () async {
    final card = await connect(p87);
    await card.close();
    await card.close();
    await expectLater(card.getPublicKey(), throwsA(isA<PgpCardException>()));
  });

  // ─── Các hàm tương ứng với OpenPgpCard ───────────────────────────

  test('verifyPin rồi sign: PIN chỉ dùng cho một chữ ký', () async {
    final card = await connect(p87);
    final v = vectors[p87]!;
    fake.policy = 0;
    await card.verifyPin('123456');
    expect(await card.sign(v.message, context: v.context), v.signature);
    await expectLater(
        card.sign(v.message, context: v.context),
        throwsA(isA<PgpCardException>()
            .having((e) => e.sw, 'sw', 0x6982)
            .having((e) => e.status, 'status', CardStatus.authError)));
    expect(fake.signatureCount, 1);
  });

  test('verifyPin(remember) tự xác thực lại trước mỗi chữ ký', () async {
    final card = await connect(p87);
    final v = vectors[p87]!;
    fake.policy = 0;
    await card.verifyPin('123456', remember: true);
    for (var i = 0; i < 3; i++) {
      expect(await card.sign(v.message, context: v.context), v.signature);
    }
    expect(fake.signatureCount, 3);
    expect(prompts, isEmpty);
    // Đổi PIN thì PIN đã nhớ bị quên.
    await card.changePin('123456', '654321');
    await expectLater(card.sign(v.message, context: v.context),
        throwsA(isA<PgpCardException>()));
  });

  test('verifyPin sai báo số lượt còn', () async {
    final card = await connect(p87);
    await expectLater(
        card.verifyPin('111111', remember: true),
        throwsA(isA<PgpCardException>()
            .having((e) => e.retriesLeft, 'left', 2)));
    final st = await card.readPinStatus();
    expect(st.userRetries, 2);
    expect(st.adminRetries, 3);
    expect(st.singleUseForSigning, isTrue);
    await expectLater(card.sign([1]), throwsA(isA<PgpCardException>()));
  });

  test('đổi PIN, đổi PIN quản trị, đặt lại PIN', () async {
    final card = await connect(p87);
    final v = vectors[p87]!;
    await card.changePin('123456', '246810');
    expect(fake.pin, '246810');
    await expectLater(card.changePin('000000', '111111'),
        throwsA(isA<PgpCardException>().having((e) => e.retriesLeft, 'l', 2)));
    // PIN mới quá ngắn: chặn ở máy, không mất lượt.
    await expectLater(
        card.changePin('246810', '123'),
        throwsA(isA<PgpCardException>()
            .having((e) => e.status, 's', CardStatus.invalidParameters)));
    expect(fake.pinLeft, 2);

    await card.changeAdminPin('12345678', '87654321');
    expect(fake.adminPin, '87654321');

    fake.pinLeft = 0;
    await expectLater(card.sign(v.message, pin: '246810'),
        throwsA(isA<PgpCardException>().having((e) => e.sw, 'sw', 0x6983)));
    await expectLater(
        card.resetPinWithAdminPin(adminPin: '12345678', newPin: '135790'),
        throwsA(isA<PgpCardException>()));
    await card.resetPinWithAdminPin(adminPin: '87654321', newPin: '135790');
    expect(fake.pinLeft, 3);
    expect(fake.hasElevatedRights, isFalse);
    expect(await card.sign(v.message, pin: '135790', context: v.context),
        v.signature);
  });

  test('đăng ký, xoá ngón; quyền bị thu lại ngay sau lệnh', () async {
    final card = await connect(p87);
    final v = vectors[p87]!;
    fake.enrolled = false;
    await expectLater(card.enrollFingerprint(pin: '999999'),
        throwsA(isA<PgpCardException>().having((e) => e.retriesLeft, 'l', 2)));
    expect(prompts, isEmpty);

    var st = await card.enrollFingerprint(pin: '123456');
    expect(st.isEnrolled, isTrue);
    expect(prompts.single.step, FingerprintStep.touchSample);
    expect(fake.hasElevatedRights, isFalse);
    expect(await card.signWithFingerprint(v.message, context: v.context),
        v.signature);

    fake.enrollSw = 0x6A80;
    await expectLater(
        card.enrollFingerprint(pin: '123456'),
        throwsA(isA<PgpCardException>()
            .having((e) => e.fingerprint, 'fp', FingerprintFailure.sensorError)
            // firmware cũ: không có 3 byte chẩn đoán, 6A80 đủ để biết bước
            .having((e) => e.enrollStop?.stage, 'stage',
                FingerprintEnrollStage.confirm)
            .having((e) => e.enrollStop?.sensorCode, 'sensor', isNull)));
    expect(fake.hasElevatedRights, isFalse);
    // log thật 16/12/2026: dừng ở xác nhận, mã cảm biến 0x00
    fake.enrollDiag = const [0x60, 0x00, 0x00];
    await expectLater(
        card.enrollFingerprint(pin: '123456'),
        throwsA(isA<PgpCardException>()
            .having((e) => e.enrollStop?.stage, 'stage',
                FingerprintEnrollStage.confirm)
            .having((e) => e.enrollStop?.sample, 'sample', isNull)
            .having((e) => e.enrollStop?.sensorCode, 'sensor', 0)
            .having((e) => e.message, 'message',
                endsWith('[dừng ở: chạm xác nhận; mã cảm biến 0x00]'))));
    // firmware mới: lỗi kèm [bước, mã cảm biến, bị huỷ]
    fake.enrollSw = 0x6F05;
    fake.enrollDiag = const [0x21, 0x26, 0x00];
    await expectLater(
        card.enrollFingerprint(pin: '123456'),
        throwsA(isA<PgpCardException>()
            .having((e) => e.sw, 'sw', 0x6F05)
            .having((e) => e.enrollStop?.stage, 'stage',
                FingerprintEnrollStage.captureSample)
            .having((e) => e.enrollStop?.sample, 'sample', 1)
            .having((e) => e.enrollStop?.sensorCode, 'sensor', 0x26)
            .having((e) => e.message, 'message',
                allOf(contains('lấy mẫu lần 1'), contains('0x26')))));
    fake.enrollDiag = const [];
    fake.enrollSw = 0x9000;
    await card.enrollFingerprint(pin: '123456');

    st = await card.deleteFingerprint(pin: '123456');
    expect(st.isEnrolled, isFalse);
    fake.enrolled = true;
    st = await card.deleteAllFingerprints(adminPin: '12345678');
    expect(st.isEnrolled, isFalse);
    expect(fake.hasElevatedRights, isFalse);
  });

  test('quản trị đặt chế độ và số lượt vân tay', () async {
    final card = await connect(p87);
    fake.fpLeft = 0;
    final st = await card.setFingerprintPolicy(FingerprintMode.fingerOnly,
        adminPin: '12345678', maxTries: 3);
    expect(st.mode, FingerprintMode.fingerOnly);
    expect(st.fingerprintMaxTries, 3);
    expect(st.fingerprintTriesLeft, 3);
    expect(fake.hasElevatedRights, isFalse);
    await expectLater(
        card.setFingerprintPolicy(FingerprintMode.pinOnly,
            adminPin: '12345678', maxTries: 16),
        throwsA(isA<PgpCardException>()));
    await expectLater(
        card.setFingerprintPolicy(FingerprintMode.pinOnly, adminPin: 'sai-pin-'),
        throwsA(isA<PgpCardException>().having((e) => e.retriesLeft, 'l', 2)));
  });

  test('khoá công khai: keyId, lưu và nạp lại từ SPKI', () async {
    final card = await connect(p87);
    final key = await card.getPublicKey();
    expect(key.keyId.length, 32);
    final again = MlDsaPublicKey.fromSpki(key.spkiDer);
    expect(again.parameterSet, p87);
    expect(again.bytes, key.bytes);
    expect(again.keyIdHex, key.keyIdHex);
    expect(() => MlDsaPublicKey.fromSpki(Uint8List(100)),
        throwsA(isA<FormatException>()));
    expect(card.isClosed, isFalse);
  });

  group('chứng thư', () {
    final fx = jsonDecode(File('test/pdf/fixtures/keys.json').readAsStringSync())
        as Map<String, dynamic>;
    final ml = fx['mldsa'] as Map<String, dynamic>;
    Uint8List hex(String h) => Uint8List.fromList([
          for (var i = 0; i < h.length; i += 2)
            int.parse(h.substring(i, i + 2), radix: 16)
        ]);
    final pk87 = hex((ml['pk'] as Map)['87'] as String);
    final certs = (ml['certs'] as Map).map((k, v) => MapEntry(k as String, hex(v as String)));

    Future<PqcCard> device() {
      fake = FakePqcApplet()..setKey(p87, pk87);
      return PqcCard.connect(transport: fake);
    }

    test('nạp cần PIN quản trị, đọc không cần PIN, xoá', () async {
      final card = await device();
      final cert = certs['self87']!;
      expect(await card.readCertificate(), isNull);
      await expectLater(
          card.writeCertificate(cert, adminPin: 'sai-pin-'),
          throwsA(isA<PgpCardException>().having((e) => e.retriesLeft, 'l', 2)));
      expect(await card.readCertificate(), isNull);
      await card.writeCertificate(cert, adminPin: '12345678');
      expect(fake.hasElevatedRights, isFalse);
      // nhiều APDU: các APDU đầu CLA 90, APDU cuối CLA 80
      final puts = fake.log.where((l) => l.substring(2, 4) == 'd8').toList();
      expect(puts.length, (cert.length / 255).ceil());
      expect(puts.last, '80d80000');
      expect(puts.take(puts.length - 1).toSet(), {'90d80000'});
      expect(await card.readCertificate(), cert);
      expect(X509Certificate((await card.readCertificate())!).mlDsaPublicKey!.keyIdHex,
          (await card.getPublicKey()).keyIdHex);
      await card.deleteCertificate(adminPin: '12345678');
      expect(await card.readCertificate(), isNull);
      expect(fake.hasElevatedRights, isFalse);
    });

    test('từ chối chứng thư của khoá khác mà không gửi PIN', () async {
      final card = await device();
      for (final bad in [certs['ee65']!, Uint8List(300), Uint8List(0), Uint8List(12289)]) {
        await expectLater(
            card.writeCertificate(bad, adminPin: '12345678'),
            throwsA(isA<PgpCardException>()
                .having((e) => e.status, 'status', CardStatus.invalidParameters)));
      }
      expect(fake.log.where((l) => l.startsWith('0020')), isEmpty);
    });

    test('firmware cũ chưa có lệnh chứng thư', () async {
      final card = await device();
      fake.supportsCertificate = false;
      await expectLater(
          card.readCertificate(),
          throwsA(isA<PgpCardException>()
              .having((e) => e.status, 'status', CardStatus.operationNotSupported)));
      await expectLater(
          card.writeCertificate(certs['self87']!, adminPin: '12345678'),
          throwsA(isA<PgpCardException>()
              .having((e) => e.status, 'status', CardStatus.operationNotSupported)));
    });
  });
}
