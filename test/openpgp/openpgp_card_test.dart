import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:nfcsigner/nfcsigner.dart';
import 'package:nfcsigner/src/openpgp/bytes.dart';
import 'package:nfcsigner/src/openpgp/tlv.dart';

import 'fake_openpgp_card.dart';

Matcher throwsCard(CardStatus status) => throwsA(
    isA<PgpCardException>().having((e) => e.status, 'status', status));

void main() {
  late FakeRsaKey rsaSig, rsaDec, rsaAut;

  setUpAll(() {
    rsaSig = FakeRsaKey.generate(2048);
    rsaDec = FakeRsaKey.generate(2048);
    rsaAut = FakeRsaKey.generate(2048);
  });

  FakeOpenPgpCard rsaCard({bool singleUse = true}) => FakeOpenPgpCard(keys: {
        CardKeySlot.signature: rsaSig,
        CardKeySlot.decryption: rsaDec,
        CardKeySlot.authentication: rsaAut,
      }, singleUseSigningPin: singleUse);

  FakeOpenPgpCard ecCard(CardCurve curve, {CardCurve? decCurve}) =>
      FakeOpenPgpCard(keys: {
        CardKeySlot.signature: FakeEcKey.generate(curve, EcUsage.ecdsa),
        CardKeySlot.decryption: FakeEcKey.generate(decCurve ?? curve, EcUsage.ecdh),
        CardKeySlot.authentication: FakeEcKey.generate(curve, EcUsage.ecdsa),
      });

  group('Nhận diện thẻ', () {
    test('đọc thuật toán từng khe — RSA', () async {
      final card = await OpenPgpCard.connect(transport: rsaCard());
      expect(card.info.algorithmOf(CardKeySlot.signature), isA<RsaAlgorithm>());
      expect((card.info.algorithmOf(CardKeySlot.decryption) as RsaAlgorithm).modulusBits,
          2048);
      expect(card.info.specVersion, '3.4');
      expect(card.info.serial, 'DEADBEEF');
      expect(card.info.pinStatus.userRetries, 3);
      expect(card.info.pinStatus.singleUseForSigning, isTrue);
      expect(card.info.maxChallengeLength, 32);
      await card.close();
    });

    test('đọc thuật toán từng khe — ECC', () async {
      final card = await OpenPgpCard.connect(transport: ecCard(CardCurve.p256));
      final sig = card.info.algorithmOf(CardKeySlot.signature) as EcAlgorithm;
      final dec = card.info.algorithmOf(CardKeySlot.decryption) as EcAlgorithm;
      expect(sig.curve, CardCurve.p256);
      expect(sig.usage, EcUsage.ecdsa);
      expect(dec.usage, EcUsage.ecdh);
      await card.close();
    });

    test('khoá công khai dài hơn 250 byte được gom qua GET RESPONSE', () async {
      final fake = rsaCard();
      final card = await OpenPgpCard.connect(transport: fake);
      final pub = await card.readPublicKey(CardKeySlot.decryption) as RsaCardPublicKey;
      expect(pub.modulus, rsaDec.pub.modulus);
      expect(fake.log.any((a) => a[1] == 0xC0), isTrue,
          reason: 'phải có ít nhất một GET RESPONSE');
      await card.close();
    });
  });

  group('PIN', () {
    test('sai PIN báo số lần thử còn lại', () async {
      final card = await OpenPgpCard.connect(transport: rsaCard());
      await expectLater(
          card.verifyPin('000000'),
          throwsA(isA<PgpCardException>()
              .having((e) => e.retriesLeft, 'retriesLeft', 2)
              .having((e) => e.status, 'status', CardStatus.authError)));
      await card.close();
    });

    test('PIN quá ngắn bị chặn trước khi tới thẻ (không mất lượt)', () async {
      final fake = rsaCard();
      final card = await OpenPgpCard.connect(transport: fake);
      await expectLater(card.verifyPin('12'), throwsCard(CardStatus.invalidParameters));
      expect(fake.retries, 3);
      await card.close();
    });

    test('ký khi chưa có PIN → authError', () async {
      final card = await OpenPgpCard.connect(transport: rsaCard());
      await expectLater(card.sign([1, 2, 3]), throwsCard(CardStatus.authError));
      await card.close();
    });

    test('PIN một chữ ký: không nhớ PIN thì chữ ký thứ hai cần PIN lại', () async {
      final card = await OpenPgpCard.connect(transport: rsaCard());
      await card.verifyPin('123456');
      await card.sign([1]);
      await expectLater(card.sign([2]), throwsCard(CardStatus.authError));
      await card.close();
    });

    test('PIN một chữ ký: remember=true tự xác thực lại', () async {
      final card = await OpenPgpCard.connect(transport: rsaCard());
      await card.verifyPin('123456', remember: true);
      await card.sign([1]);
      await card.sign([2]);
      await card.close();
    });

    test('PIN nhiều chữ ký: không cần nhớ', () async {
      final card = await OpenPgpCard.connect(transport: rsaCard(singleUse: false));
      await card.verifyPin('123456');
      await card.sign([1]);
      await card.sign([2]);
      await card.close();
    });

    test('scope=signing không mở khoá giải mã', () async {
      final card = await OpenPgpCard.connect(transport: rsaCard());
      await card.verifyPin('123456', scope: PinScope.signing);
      final pub = await card.readPublicKey(CardKeySlot.decryption);
      final blob = KeyWrap.wrap(pub, KeyWrap.generateKey(), context: 'x');
      await expectLater(card.unwrapKey(blob, context: 'x'),
          throwsCard(CardStatus.authError));
      await card.close();
    });
  });

  group('Ký', () {
    for (final curve in [null, CardCurve.p256, CardCurve.p384, CardCurve.p521,
      CardCurve.brainpoolP256r1, CardCurve.brainpoolP512r1]) {
      final name = curve?.displayName ?? 'RSA-2048';
      test('ký + xác minh — $name', () async {
        final card = await OpenPgpCard.connect(
            transport: curve == null ? rsaCard() : ecCard(curve));
        await card.verifyPin('123456', remember: true);
        final msg = utf8.encode('Hợp đồng số 42');
        final sig = await card.sign(msg);
        final pub = await card.readPublicKey(CardKeySlot.signature);
        final hash = curve?.defaultHash ?? HashAlgorithm.sha256;
        expect(pub.verify(msg, sig, hash: hash), isTrue);
        expect(pub.verify(utf8.encode('Hợp đồng số 43'), sig, hash: hash), isFalse);
        if (curve != null) {
          expect(sig.length, 2 * curve.fieldBytes);
          final der = EcdsaSignature.rawToDer(sig);
          expect(pub.verify(msg, der, hash: hash), isTrue);
          expect(EcdsaSignature.derToRaw(der, curve.fieldBytes), sig);
        }
        await card.close();
      });
    }

    test('RSA ký với SHA-512', () async {
      final card = await OpenPgpCard.connect(transport: rsaCard());
      await card.verifyPin('123456');
      final sig = await card.sign([9, 9], hash: HashAlgorithm.sha512);
      final pub = await card.readPublicKey(CardKeySlot.signature);
      expect(pub.verify([9, 9], sig, hash: HashAlgorithm.sha512), isTrue);
      await card.close();
    });

    test('chữ ký hỏng từ thẻ bị chặn, không trả ra ngoài', () async {
      final fake = rsaCard()..corruptSignatures = true;
      final card = await OpenPgpCard.connect(transport: fake);
      await card.verifyPin('123456');
      await expectLater(card.sign([1]), throwsCard(CardStatus.unknownError));
      await card.close();
    });

    test('INTERNAL AUTHENTICATE — RSA và ECC', () async {
      for (final t in [rsaCard(), ecCard(CardCurve.p256)]) {
        final card = await OpenPgpCard.connect(transport: t);
        await card.verifyPin('123456');
        final digest = HashAlgorithm.sha256.hash([7]);
        final sig = await card.authenticate(digest);
        final pub = await card.readPublicKey(CardKeySlot.authentication);
        expect(pub.verifyDigest(digest, sig), isTrue);
        await card.close();
      }
    });
  });

  group('Đổi / đặt lại PIN', () {
    test('đổi PIN: PIN mới dùng được, PIN cũ thì không, PIN đã nhớ bị quên', () async {
      final fake = rsaCard();
      final card = await OpenPgpCard.connect(transport: fake);
      await card.verifyPin('123456', remember: true);
      await card.changePin('123456', '654321');
      expect(fake.pin, '654321');
      await expectLater(card.sign(utf8.encode('x')), throwsCard(CardStatus.authError));
      await card.verifyPin('654321');
      expect(await card.sign(utf8.encode('x')), hasLength(256));
      await card.close();
    });

    test('đổi PIN với PIN cũ sai: báo số lần thử', () async {
      final card = await OpenPgpCard.connect(transport: rsaCard());
      await expectLater(card.changePin('000000', '654321'),
          throwsA(isA<PgpCardException>().having((e) => e.retriesLeft, 'left', 2)));
      await card.close();
    });

    test('PIN mới quá ngắn bị chặn trước khi gửi', () async {
      final fake = rsaCard();
      final card = await OpenPgpCard.connect(transport: fake);
      final sent = fake.log.length;
      await expectLater(card.changePin('123456', '12'), throwsCard(CardStatus.invalidParameters));
      expect(fake.log.length, sent);
      await card.close();
    });

    test('đổi PIN quản trị; đặt lại PIN bằng PIN quản trị mở khoá PIN', () async {
      final fake = rsaCard()..retries = 0;
      final card = await OpenPgpCard.connect(transport: fake);
      await card.changeAdminPin('12345678', '87654321');
      expect(fake.adminPin, '87654321');
      await card.resetPinWithAdminPin(adminPin: '87654321', newPin: '111111');
      expect(fake.pin, '111111');
      expect(fake.retries, 3);
      expect(fake.verified83, isFalse); // admin state dropped right after
      await card.close();
    });

    test('đặt lại PIN bằng mã reset', () async {
      final fake = rsaCard()..resetCode = 'RESET-CODE';
      final card = await OpenPgpCard.connect(transport: fake);
      await card.resetPinWithResetCode(resetCode: 'RESET-CODE', newPin: '222222');
      expect(fake.pin, '222222');
      await expectLater(
          card.resetPinWithResetCode(resetCode: 'WRONG-CODE', newPin: '333333'),
          throwsA(isA<PgpCardException>()));
      await card.close();
    });
  });

  group('Chứng thư', () {
    test('đọc chứng thư theo khe (SELECT DATA + GET DATA 7F21)', () async {
      final fake = rsaCard();
      fake.certificates[CardKeySlot.signature] = Uint8List.fromList([0x30, 0x03, 1, 2, 3]);
      fake.certificates[CardKeySlot.authentication] = Uint8List.fromList([0x30, 0x01, 9]);
      final card = await OpenPgpCard.connect(transport: fake);
      expect(await card.readCertificate(CardKeySlot.signature), [0x30, 0x03, 1, 2, 3]);
      expect(await card.readCertificate(CardKeySlot.authentication), [0x30, 0x01, 9]);
      expect(await card.readCertificate(CardKeySlot.decryption), isNull);
      await card.close();
    });

    test('chứng thư dài (nhiều khối 61xx)', () async {
      final fake = rsaCard();
      final big = Uint8List.fromList(List.generate(1200, (i) => i & 0xFF));
      fake.certificates[CardKeySlot.signature] = big;
      final card = await OpenPgpCard.connect(transport: fake);
      expect(await card.readCertificate(CardKeySlot.signature), big);
      await card.close();
    });

    test('thẻ cũ không có SELECT DATA: chỉ khe AUT', () async {
      final fake = rsaCard()..noSelectData = true;
      fake.certificates[CardKeySlot.authentication] = Uint8List.fromList([0x30, 0x01, 7]);
      final card = await OpenPgpCard.connect(transport: fake);
      expect(await card.readCertificate(CardKeySlot.signature), isNull);
      expect(await card.readCertificate(CardKeySlot.authentication), [0x30, 0x01, 7]);
      await card.close();
    });
  });

  group('Wrap / unwrap', () {
    for (final curve in [null, CardCurve.p256, CardCurve.p384, CardCurve.p521,
      CardCurve.brainpoolP384r1, CardCurve.brainpoolP512r1]) {
      final name = curve?.displayName ?? 'RSA-2048';
      test('vòng tròn — $name', () async {
        final fake = curve == null ? rsaCard() : ecCard(curve);
        final card = await OpenPgpCard.connect(transport: fake);
        final pub = await card.readPublicKey(CardKeySlot.decryption);
        final dek = KeyWrap.generateKey();
        // Bọc không cần PIN, không cần thẻ.
        final blob = KeyWrap.wrap(pub, dek, context: 'myapp/files');
        expect(KeyWrap.tryKeyIdOf(blob), pub.keyId);

        await card.verifyPin('123456');
        expect(await card.unwrapKey(blob, context: 'myapp/files'), dek);
        await card.close();
      });
    }

    test('sai context → integrityError', () async {
      final card = await OpenPgpCard.connect(transport: ecCard(CardCurve.p256));
      await card.verifyPin('123456');
      final pub = await card.readPublicKey(CardKeySlot.decryption);
      final blob = KeyWrap.wrap(pub, KeyWrap.generateKey(), context: 'app-A');
      await expectLater(card.unwrapKey(blob, context: 'app-B'),
          throwsCard(CardStatus.integrityError));
      await card.close();
    });

    test('sửa một byte bất kỳ của blob → bị phát hiện', () async {
      final card = await OpenPgpCard.connect(transport: rsaCard());
      await card.verifyPin('123456');
      final pub = await card.readPublicKey(CardKeySlot.decryption);
      final blob = KeyWrap.wrap(pub, KeyWrap.generateKey(), context: 'c');
      // Vùng enc (RSA), nonce, bản mã, tag.
      for (final pos in [45, 300, blob.length - 30, blob.length - 1]) {
        final bad = Uint8List.fromList(blob)..[pos] ^= 0x01;
        await expectLater(card.unwrapKey(bad, context: 'c'),
            throwsA(isA<PgpCardException>()), reason: 'byte $pos');
      }
      await card.close();
    });

    test('blob bọc cho thẻ khác bị từ chối trước khi tới thẻ', () async {
      final other = ecCard(CardCurve.p256);
      final otherCard = await OpenPgpCard.connect(transport: other);
      final otherPub = await otherCard.readPublicKey(CardKeySlot.decryption);
      await otherCard.close();

      final fake = ecCard(CardCurve.p256);
      final card = await OpenPgpCard.connect(transport: fake);
      await card.verifyPin('123456');
      final blob = KeyWrap.wrap(otherPub, KeyWrap.generateKey(), context: 'c');
      final before = fake.log.length;
      await expectLater(card.unwrapKey(blob, context: 'c'),
          throwsCard(CardStatus.invalidParameters));
      expect(fake.log.skip(before).where((a) => a[1] == 0x2A), isEmpty);
      await card.close();
    });

    test('bọc cho nhiều thẻ, mỗi thẻ tự tìm blob của mình', () async {
      final a = ecCard(CardCurve.p256);
      final b = rsaCard();
      final cardA = await OpenPgpCard.connect(transport: a);
      final cardB = await OpenPgpCard.connect(transport: b);
      final dek = KeyWrap.generateKey();
      final blobs = KeyWrap.wrapForAll([
        await cardA.readPublicKey(CardKeySlot.decryption),
        await cardB.readPublicKey(CardKeySlot.decryption),
      ], dek, context: 'shared');
      await cardA.verifyPin('123456');
      await cardB.verifyPin('123456');
      expect(await cardA.unwrapKeyFromAny(blobs, context: 'shared'), dek);
      expect(await cardB.unwrapKeyFromAny(blobs, context: 'shared'), dek);
      await cardA.close();
      await cardB.close();
    });

    test('DEK dài tuỳ ý với RSA (không bị giới hạn khối RSA)', () async {
      final card = await OpenPgpCard.connect(transport: rsaCard());
      await card.verifyPin('123456');
      final pub = await card.readPublicKey(CardKeySlot.decryption);
      final dek = Bytes.random(4000);
      final blob = KeyWrap.wrap(pub, dek, context: 'big');
      expect(await card.unwrapKey(blob, context: 'big'), dek);
      await card.close();
    });

    test('context rỗng bị từ chối', () async {
      final card = await OpenPgpCard.connect(transport: rsaCard());
      final pub = await card.readPublicKey(CardKeySlot.decryption);
      expect(() => KeyWrap.wrap(pub, KeyWrap.generateKey(), context: ''),
          throwsArgumentError);
      await card.close();
    });
  });

  group('Nguyên thuỷ thô (tương thích S-Mail v2)', () {
    test('rsaEncrypt ↔ decipherRsa', () async {
      final card = await OpenPgpCard.connect(transport: rsaCard());
      await card.verifyPin('123456');
      final pub = await card.readPublicKey(CardKeySlot.decryption) as RsaCardPublicKey;
      final cek = KeyWrap.generateKey();
      expect(await card.decipherRsa(KeyWrap.rsaEncrypt(pub, cek)), cek);
      await card.close();
    });

    test('ecdhEncapsulate ↔ ecdh', () async {
      final card = await OpenPgpCard.connect(transport: ecCard(CardCurve.p384));
      await card.verifyPin('123456');
      final pub = await card.readPublicKey(CardKeySlot.decryption) as EcCardPublicKey;
      final kem = KeyWrap.ecdhEncapsulate(pub);
      expect(await card.ecdh(kem.ephemeralPoint), kem.sharedSecret);
      await card.close();
    });

    test('điểm ngoài đường cong bị chặn trước khi tới thẻ', () async {
      final card = await OpenPgpCard.connect(transport: ecCard(CardCurve.p256));
      await card.verifyPin('123456');
      final bogus = Uint8List(65)..[0] = 0x04..[64] = 0x07;
      await expectLater(card.ecdh(bogus), throwsArgumentError);
      await card.close();
    });

    test('gọi ECDH trên thẻ RSA → operationNotSupported', () async {
      final card = await OpenPgpCard.connect(transport: rsaCard());
      await card.verifyPin('123456');
      await expectLater(card.ecdh(Uint8List(65)),
          throwsCard(CardStatus.operationNotSupported));
      await card.close();
    });
  });

  group('Khoá công khai', () {
    test('SPKI vòng tròn và keyId ổn định — RSA + EC', () async {
      for (final t in [rsaCard(), ecCard(CardCurve.brainpoolP256r1)]) {
        final card = await OpenPgpCard.connect(transport: t);
        final pub = await card.readPublicKey(CardKeySlot.decryption);
        final again = CardPublicKey.fromSpki(pub.spkiDer);
        expect(again.keyId, pub.keyId);
        expect(again.spkiDer, pub.spkiDer);
        await card.close();
      }
    });

    test('SPKI P-256 khớp cấu trúc chuẩn (tiền tố cố định 26 byte)', () async {
      final card = await OpenPgpCard.connect(transport: ecCard(CardCurve.p256));
      final pub = await card.readPublicKey(CardKeySlot.signature);
      expect(Bytes.hex(pub.spkiDer.sublist(0, 27)),
          '3059301306072a8648ce3d020106082a8648ce3d03010703420004');
      await card.close();
    });

    test('khoá RSA yếu bị từ chối', () {
      expect(() => RsaCardPublicKey(modulus: BigInt.from(3233), exponent: BigInt.from(17)),
          throwsArgumentError);
    });
  });

  group('Vòng đời', () {
    test('tự đóng sau thời gian rảnh', () async {
      final fake = rsaCard();
      final card = await OpenPgpCard.connect(
          transport: fake, idleTimeout: const Duration(milliseconds: 50));
      await card.verifyPin('123456');
      await Future<void>.delayed(const Duration(milliseconds: 150));
      expect(card.isClosed, isTrue);
      expect(fake.closed, isTrue);
      await expectLater(card.sign([1]), throwsCard(CardStatus.communicationError));
    });

    test('close() huỷ trạng thái PIN trên thẻ (VERIFY P1=FF)', () async {
      final fake = rsaCard(singleUse: false);
      final card = await OpenPgpCard.connect(transport: fake);
      await card.verifyPin('123456');
      expect(fake.verified81 && fake.verified82, isTrue);
      await card.close();
      expect(fake.verified81 || fake.verified82, isFalse);
      expect(fake.closed, isTrue);
    });

    test('close() chờ lệnh đang chạy xong', () async {
      final card = await OpenPgpCard.connect(transport: rsaCard());
      await card.verifyPin('123456');
      final pending = card.sign([1]);
      await card.close();
      expect(await pending, isNotEmpty);
    });

    test('lệnh gọi song song được tuần tự hoá', () async {
      final card = await OpenPgpCard.connect(transport: rsaCard(singleUse: false));
      await card.verifyPin('123456');
      final results = await Future.wait([
        for (var i = 0; i < 5; i++) card.sign([i]),
      ]);
      final pub = await card.readPublicKey(CardKeySlot.signature);
      for (var i = 0; i < 5; i++) {
        expect(pub.verify([i], results[i]), isTrue);
      }
      await card.close();
    });

    test('GET CHALLENGE', () async {
      final card = await OpenPgpCard.connect(transport: rsaCard());
      expect((await card.getChallenge(32)).length, 32);
      await expectLater(card.getChallenge(64), throwsArgumentError);
      await card.close();
    });
  });

  group('TLV', () {
    test('độ dài vượt dữ liệu → FormatException', () {
      expect(() => Tlv.parseAll(Uint8List.fromList([0x81, 0x05, 1, 2])),
          throwsFormatException);
    });

    test('tag 2 byte và độ dài dạng dài', () {
      final enc = Tlv.encode(0x7F49, Uint8List(300));
      final t = Tlv.parseAll(enc).single;
      expect(t.tag, 0x7F49);
      expect(t.value.length, 300);
    });
  });
}
