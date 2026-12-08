import 'dart:convert';

import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:nfcsigner/nfcsigner.dart';
import 'package:nfcsigner/src/pdf/pdf_document.dart';

import 'test_ec.dart';
import 'test_rsa.dart';

// Chứng thư tự ký có tên tiếng Việt và UID, chỉ dùng để kiểm tra phần đọc
// thông tin chứng thư (khóa của nó không dùng để ký).
const _vnCertB64 = 'MIICxTCCAi6gAwIBAgIFAKvN7wEwDQYJKoZIhvcNAQELBQAwfDELMAkGA1UEBhMCVk4xEjAQBgNVBAgMCUjDoCBO4buZaTEfMB0GA1UECgwWQ8O0bmcgdHkgVE5ISCBWw60gZOG7pTEYMBYGA1UEAwwPTmd1eeG7hW4gVsSDbiBBMR4wHAYKCZImiZPyLGQBAQwOTVNUOjAxMDEyMzQ1NjcwHhcNMjYxMjA4MDc0MTUxWhcNMjcxMjA4MDc0MTUxWjB8MQswCQYDVQQGEwJWTjESMBAGA1UECAwJSMOgIE7hu5lpMR8wHQYDVQQKDBZDw7RuZyB0eSBUTkhIIFbDrSBk4bulMRgwFgYDVQQDDA9OZ3V54buFbiBWxINuIEExHjAcBgoJkiaJk/IsZAEBDA5NU1Q6MDEwMTIzNDU2NzCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEA5ULdiQhEVtU1AlCg6VMIserFFIK77wSM+3hL2D8cUqyikEFy6jqyc1jPfE2/LeYH+y1qZRxaOEMhp0DelbDDub0iXGlzy/riATaaynHRYAPrknABMjSSm3dTN2nNiYoBflx7fuuNmL0V54GODgXBrlNLJou3QNfel7ZSO/JuvG8CAwEAAaNTMFEwHQYDVR0OBBYEFDoONAuRl4/m/DM7V6T13LLOZK1ZMB8GA1UdIwQYMBaAFDoONAuRl4/m/DM7V6T13LLOZK1ZMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADgYEAzC8f4PT85DBvDK8vWD9AMnCeknPSv46nRgPIRI003XgiZqk8slcZAQWWti/ZEFkxGiiRHc/o6vyRHHHJG+4CvhJ1lzGrdn8XHiG1AEwwDrGkp90r1blrNgpqWz5W6mTAN9Wxt3B26517W+R8nVrkCZPiIsM/hhttqj455kHmWkU=';

const _module = r'C:\Windows\System32\token_pkcs11.dll';

Map<String, Object> _nativeCert(Uint8List der) => {
      'slotId': 3,
      'tokenLabel': 'VNPT-CA',
      'tokenSerial': '1234ABCD',
      'tokenManufacturer': 'Vendor',
      'tokenModel': 'Model X',
      'protectedAuthPath': false,
      'loginRequired': true,
      'pinCountLow': true,
      'pinFinalTry': false,
      'pinLocked': false,
      'pinToBeChanged': false,
      'minPinLength': 4,
      'maxPinLength': 16,
      'label': 'Cert label',
      'id': Uint8List.fromList([0xA1, 0x02]),
      'certificate': der,
    };

/// PDF một trang tối thiểu.
Uint8List _onePagePdf() {
  final objs = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>',
  ];
  final b = StringBuffer('%PDF-1.4\n');
  final offsets = <int>[];
  for (var i = 0; i < objs.length; i++) {
    offsets.add(b.length);
    b.write('${i + 1} 0 obj\n${objs[i]}\nendobj\n');
  }
  final xref = b.length;
  b.write('xref\n0 4\n0000000000 65535 f\r\n');
  for (final o in offsets) {
    b.write('${o.toString().padLeft(10, '0')} 00000 n\r\n');
  }
  b.write('trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n$xref\n%%EOF\n');
  return Uint8List.fromList(latin1.encode(b.toString()));
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('nfcsigner');
  final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  final testCert = base64.decode(testCertB64);

  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  test('liệt kê chứng thư: map native và thông tin X.509', () async {
    messenger.setMockMethodCallHandler(channel, (call) async {
      expect(call.method, 'pkcs11ListCertificates');
      expect(call.arguments, {'modulePath': _module});
      return [_nativeCert(base64.decode(_vnCertB64))];
    });
    final r = await Nfcsigner.pkcs11ListCertificates(modulePath: _module);
    expect(r.isSuccess, isTrue, reason: r.message);
    final c = r.data!.single;
    expect(c.modulePath, _module);
    expect(c.slotId, 3);
    expect(c.tokenSerial, '1234ABCD');
    expect(c.id, [0xA1, 0x02]);
    expect(c.subject,
        'C=VN, ST=Hà Nội, O=Công ty TNHH Ví dụ, CN=Nguyễn Văn A, UID=MST:0101234567');
    expect(c.subjectCommonName, 'Nguyễn Văn A');
    expect(c.issuerCommonName, 'Nguyễn Văn A');
    expect(c.serialNumber, 'ABCDEF01');
    expect(c.notBefore, DateTime.utc(2026, 12, 8, 7, 41, 51));
    expect(c.notAfter, DateTime.utc(2027, 12, 8, 7, 41, 51));
  });

  test('chứng thư hỏng không làm lỗi danh sách', () async {
    messenger.setMockMethodCallHandler(
        channel, (call) async => [_nativeCert(Uint8List.fromList([1, 2, 3]))]);
    final c = (await Nfcsigner.pkcs11ListCertificates(modulePath: _module)).data!.single;
    expect(c.subject, '');
    expect(c.subjectCommonName, 'Cert label');
    expect(c.isValidNow, isFalse);
  });

  test('ký PDF qua PKCS#11: gửi đúng token, khóa, PIN và DigestInfo', () async {
    final cert = Pkcs11Certificate.fromMap(_module, _nativeCert(testCert));
    Map<dynamic, dynamic>? args;
    messenger.setMockMethodCallHandler(channel, (call) async {
      expect(call.method, 'pkcs11Sign');
      args = call.arguments as Map;
      final di = args!['dataToSign'] as Uint8List;
      return {'signature': testRsaSign(di), 'certificate': testCert};
    });
    final pdf = _onePagePdf();
    final r = await Nfcsigner.signPdfWithPkcs11(
      pdfBytes: pdf,
      certificate: cert,
      pin: '123456',
      reason: 'Phê duyệt',
    );
    expect(r.isSuccess, isTrue, reason: r.message);
    expect(args!['modulePath'], _module);
    expect(args!['tokenSerial'], '1234ABCD');
    expect(args!['slotId'], 3);
    expect(args!['keyId'], [0xA1, 0x02]);
    expect(args!['pin'], '123456');
    // DigestInfo SHA-256: 19 byte tiền tố + 32 byte hash.
    expect((args!['dataToSign'] as Uint8List).length, 51);

    final out = r.data!;
    expect(out.sublist(0, pdf.length), pdf);
    final doc = PdfDocument.parse(out);
    final page = doc.resolve(doc.pageRefs().single) as PdfDict;
    final widget = doc.resolve((doc.resolve(page['Annots']) as PdfArray).items.single) as PdfDict;
    expect(((doc.resolve(widget['V']) as PdfDict)['SubFilter'] as PdfName).raw,
        'adbe.pkcs7.detached');
  });

  test('token không lưu chứng thư: dùng chứng thư đã liệt kê', () async {
    final cert = Pkcs11Certificate.fromMap(_module, _nativeCert(testCert));
    messenger.setMockMethodCallHandler(channel, (call) async {
      final di = (call.arguments as Map)['dataToSign'] as Uint8List;
      return {'signature': testRsaSign(di), 'certificate': Uint8List(0)};
    });
    final r = await Nfcsigner.pkcs11Sign(
        certificate: cert, pin: '1', dataToSign: CryptoUtils.createSha256DigestInfo(Uint8List(1)));
    expect(r.isSuccess, isTrue, reason: r.message);
    expect(r.data!.certificate, testCert);
  });

  test('ký XML qua PKCS#11', () async {
    final cert = Pkcs11Certificate.fromMap(_module, _nativeCert(testCert));
    messenger.setMockMethodCallHandler(channel, (call) async {
      final di = (call.arguments as Map)['dataToSign'] as Uint8List;
      return {'signature': testRsaSign(di), 'certificate': testCert};
    });
    final r = await Nfcsigner.signXmlWithPkcs11(
        xmlContent: '<root><a>1</a></root>', certificate: cert, pin: '1');
    expect(r.isSuccess, isTrue, reason: r.message);
    expect(r.data, contains('SignatureValue'));
    expect(r.data, contains(testCertB64.substring(0, 40)));
  });

  test('sai PIN: lỗi xác thực, không có PDF', () async {
    final cert = Pkcs11Certificate.fromMap(_module, _nativeCert(testCert));
    messenger.setMockMethodCallHandler(channel, (call) async {
      throw PlatformException(
          code: 'AUTH_ERROR', message: 'Sai mã PIN. Chỉ còn 1 lần thử.', details: {'ckr': 0xA0});
    });
    final r = await Nfcsigner.signPdfWithPkcs11(
        pdfBytes: _onePagePdf(), certificate: cert, pin: '0');
    expect(r.status, CardStatus.authError);
    expect(r.message, 'Sai mã PIN. Chỉ còn 1 lần thử.');
    expect(r.data, isNull);
  });

  test('nền tảng chưa hỗ trợ', () async {
    messenger.setMockMethodCallHandler(channel, (call) async => throw MissingPluginException());
    final r = await Nfcsigner.pkcs11ListCertificates(modulePath: _module);
    expect(r.status, CardStatus.operationNotSupported);
  });

  group('mở rộng', () {
    final ecCert = Pkcs11Certificate.fromMap(_module, _nativeCert(b64(testEcP256CertB64)));
    final rsaCert = Pkcs11Certificate.fromMap(_module, _nativeCert(testCert));

    test('chứng thư có khóa công khai và tình trạng PIN', () {
      expect(rsaCert.keyAlgorithm, PublicKeyAlgorithm.rsa);
      expect(rsaCert.publicKey!.keySizeBits, 2048);
      expect(ecCert.keyAlgorithm, PublicKeyAlgorithm.ec);
      expect(ecCert.publicKey!.ecCurve, EcCurve.p256);
      expect(rsaCert.token.pinStatus, Pkcs11PinStatus.countLow);
      expect(rsaCert.token.minPinLength, 4);
    });

    test('pkcs11GetTokenInfo', () async {
      messenger.setMockMethodCallHandler(channel, (call) async {
        expect(call.method, 'pkcs11GetTokenInfo');
        expect(call.arguments, {'modulePath': _module, 'tokenSerial': '1234ABCD', 'slotId': 3});
        return {..._nativeCert(testCert), 'pinFinalTry': true};
      });
      final r = await Nfcsigner.pkcs11GetTokenInfo(certificate: rsaCert);
      expect(r.isSuccess, isTrue, reason: r.message);
      expect(r.data!.pinStatus, Pkcs11PinStatus.finalTry);
      expect(r.data!.serial, '1234ABCD');
      expect(r.data!.maxPinLength, 16);
    });

    test('pkcs11Decrypt', () async {
      messenger.setMockMethodCallHandler(channel, (call) async {
        expect(call.method, 'pkcs11Decrypt');
        final a = call.arguments as Map;
        expect(a['keyId'], [0xA1, 0x02]);
        expect(a['mechanism'], 'RSA_PKCS');
        expect(a['encryptedData'], [9, 9]);
        expect(a['pin'], '1234');
        return Uint8List.fromList(utf8.encode('bí mật'));
      });
      final r = await Nfcsigner.pkcs11Decrypt(
          certificate: rsaCert, pin: '1234', encryptedData: Uint8List.fromList([9, 9]));
      expect(utf8.decode(r.data!), 'bí mật');
    });

    test('khóa EC: gửi CKM_ECDSA với hash thô, nhận r||s', () async {
      Map<dynamic, dynamic>? args;
      messenger.setMockMethodCallHandler(channel, (call) async {
        args = call.arguments as Map;
        return {'signature': testEcdsaSign(CryptoUtils.createSha256DigestInfo(Uint8List(0))), 'certificate': Uint8List(0)};
      });
      final di = CryptoUtils.createSha256DigestInfo(Uint8List(0));
      final r = await Nfcsigner.pkcs11Sign(certificate: ecCert, pin: '1', dataToSign: di);
      expect(r.isSuccess, isTrue, reason: r.message);
      expect(args!['mechanism'], 'ECDSA');
      expect(args!['dataToSign'], di.sublist(19), reason: 'chỉ gửi hash 32 byte');
      expect(r.data!.signature.length, 64);
    });

    test('ký PDF bằng khóa EC: CMS dùng ecdsa-with-SHA256 và chữ ký DER', () async {
      messenger.setMockMethodCallHandler(channel, (call) async {
        final hash = (call.arguments as Map)['dataToSign'] as Uint8List;
        // Mock token: ký hash (dựng lại DigestInfo để dùng hàm ký của test).
        final di = Uint8List.fromList([...CryptoUtils.createSha256DigestInfo(Uint8List(0)).sublist(0, 19), ...hash]);
        return {'signature': testEcdsaSign(di), 'certificate': b64(testEcP256CertB64)};
      });
      final r = await Nfcsigner.signPdfWithPkcs11(
        pdfBytes: _onePagePdf(),
        certificate: ecCert,
        pin: '1',
        signatureConfig: PdfSignatureConfig(signDate: DateTime(2026, 12, 8)),
      );
      expect(r.isSuccess, isTrue, reason: r.message);
      final doc = PdfDocument.parse(r.data!);
      final page = doc.resolve(doc.pageRefs().single) as PdfDict;
      final widget = doc.resolve((doc.resolve(page['Annots']) as PdfArray).items.single) as PdfDict;
      final cms = Uint8List.fromList(((doc.resolve(widget['V']) as PdfDict)['Contents'] as PdfString).bytes);
      final ecdsaWithSha256 = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
      expect(_indexOf(cms, ecdsaWithSha256), greaterThan(0));
      final outPath = Platform.environment['NFCSIGNER_EC_PDF_OUT'];
      if (outPath != null) File(outPath).writeAsBytesSync(r.data!);
    });

    test('ký XML bằng khóa EC: SignatureMethod ecdsa-sha256, SignatureValue r||s', () async {
      messenger.setMockMethodCallHandler(channel, (call) async {
        final hash = (call.arguments as Map)['dataToSign'] as Uint8List;
        final di = Uint8List.fromList([...CryptoUtils.createSha256DigestInfo(Uint8List(0)).sublist(0, 19), ...hash]);
        return {'signature': testEcdsaSign(di), 'certificate': b64(testEcP256CertB64)};
      });
      const xml = '<root><a>1</a></root>';
      final r = await Nfcsigner.signXmlWithPkcs11(xmlContent: xml, certificate: ecCert, pin: '1');
      expect(r.isSuccess, isTrue, reason: r.message);
      expect(r.data, contains('xmldsig-more#ecdsa-sha256'));
      final sigValue = RegExp(r'<ds:SignatureValue>([^<]+)<').firstMatch(r.data!)!.group(1)!;
      final raw = base64.decode(sigValue);
      expect(raw.length, 64);
      final di = XmlSigner.createDigestInfoForXml(
          xmlContent: xml,
          config: const XmlSignatureConfig(signatureMethod: XmlSigner.ecdsaSha256));
      expect(SignatureVerifier.verify(certificate: b64(testEcP256CertB64), digestInfo: di, signature: raw),
          isTrue);
    });

    test('MSSP/dịch vụ ngoài với chứng thư EC: nhận r||s base64', () async {
      final prep = await Nfcsigner.preparePdfSignature(pdfBytes: _onePagePdf());
      final sig = testEcdsaSign(prep.data!.dataToBeSigned);
      final r = Nfcsigner.completePdfSignature(
        prepared: prep.data!,
        signature: Uint8List.fromList(utf8.encode(base64.encode(sig))),
        certificate: b64(testEcP256CertB64),
      );
      expect(r.isSuccess, isTrue, reason: r.message);
    });

    test('phiên: mở một lần, ký PDF + giải mã, đóng', () async {
      final calls = <String>[];
      messenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call.method);
        final a = call.arguments as Map;
        switch (call.method) {
          case 'pkcs11OpenSession':
            expect(a['pin'], '123456');
            expect(a['tokenSerial'], '1234ABCD');
            return 42;
          case 'pkcs11SessionSign':
            expect(a['sessionId'], 42);
            expect(a.containsKey('pin'), isFalse);
            return {'signature': testRsaSign(a['dataToSign'] as Uint8List), 'certificate': testCert};
          case 'pkcs11SessionDecrypt':
            expect(a['sessionId'], 42);
            return Uint8List.fromList([7]);
          case 'pkcs11CloseSession':
            expect(a['sessionId'], 42);
            return true;
        }
        fail('lệnh không mong đợi ${call.method}');
      });
      final opened = await Nfcsigner.pkcs11OpenSession(certificate: rsaCert, pin: '123456');
      final session = opened.data!;
      expect((await session.signPdf(pdfBytes: _onePagePdf())).isSuccess, isTrue);
      expect((await session.signPdf(pdfBytes: _onePagePdf())).isSuccess, isTrue);
      expect((await session.decrypt(Uint8List.fromList([1]))).data, [7]);
      await session.close();
      await session.close();
      expect(session.isClosed, isTrue);
      final after = await session.sign(CryptoUtils.createSha256DigestInfo(Uint8List(0)));
      expect(after.status, CardStatus.invalidParameters);
      expect(calls, [
        'pkcs11OpenSession',
        'pkcs11SessionSign',
        'pkcs11SessionSign',
        'pkcs11SessionDecrypt',
        'pkcs11CloseSession',
      ]);
    });

    test('lỗi native có message không phải UTF-8: không thành invalidParameters', () async {
      // Envelope lỗi của StandardMethodCodec viết tay: message là "Lỗi" theo
      // CP1258 (0xC2 không theo sau bởi byte tiếp nối) — giống chuỗi ANSI từ
      // driver token.
      List<int> str(List<int> b) => [7, b.length, ...b];
      final envelope = Uint8List.fromList([
        1,
        ...str(utf8.encode('UNKNOWN_ERROR')),
        ...str([0x4C, 0xC2, 0x69]),
        0, // details = null
      ]);
      messenger.setMockMessageHandler('nfcsigner', (_) async => ByteData.sublistView(envelope));
      addTearDown(() => messenger.setMockMessageHandler('nfcsigner', null));

      final r = await Nfcsigner.pkcs11Sign(
          certificate: rsaCert, pin: '1', dataToSign: CryptoUtils.createSha256DigestInfo(Uint8List(0)));
      expect(r.status, CardStatus.unknownError);
      expect(r.message, contains('không đọc được nội dung lỗi'));
    });

    test('DigestInfo hỏng với khóa EC vẫn là invalidParameters', () async {
      messenger.setMockMethodCallHandler(channel, (call) async => fail('không được gọi native'));
      final r = await Nfcsigner.pkcs11Sign(
          certificate: ecCert, pin: '1', dataToSign: Uint8List.fromList([1, 2, 3]));
      expect(r.status, CardStatus.invalidParameters);
    });

    test('phiên tự đóng khi không dùng', () async {
      final calls = <String>[];
      messenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call.method);
        return call.method == 'pkcs11OpenSession' ? 5 : true;
      });
      final s = (await Nfcsigner.pkcs11OpenSession(
              certificate: rsaCert, pin: '1', idleTimeout: const Duration(milliseconds: 50)))
          .data!;
      await Future<void>.delayed(const Duration(milliseconds: 150));
      expect(s.isClosed, isTrue);
      expect(calls, ['pkcs11OpenSession', 'pkcs11CloseSession']);
    });

    test('pkcs11RunInSession luôn đóng phiên; sai PIN không mở phiên', () async {
      final calls = <String>[];
      messenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call.method);
        if (call.method == 'pkcs11OpenSession') {
          if ((call.arguments as Map)['pin'] != '1') {
            throw PlatformException(code: 'AUTH_ERROR', message: 'Sai mã PIN.');
          }
          return 1;
        }
        return true;
      });
      final r = await Nfcsigner.pkcs11RunInSession<int>(
        certificate: rsaCert,
        pin: '1',
        body: (s) async => throw StateError('lỗi giữa chừng'),
      );
      expect(r.isSuccess, isFalse);
      expect(calls, ['pkcs11OpenSession', 'pkcs11CloseSession']);

      calls.clear();
      final bad = await Nfcsigner.pkcs11RunInSession<int>(
          certificate: rsaCert, pin: 'x', body: (s) async => 1);
      expect(bad.status, CardStatus.authError);
      expect(calls, ['pkcs11OpenSession']);
    });
  });
}

int _indexOf(List<int> hay, List<int> needle) {
  outer:
  for (var i = 0; i <= hay.length - needle.length; i++) {
    for (var j = 0; j < needle.length; j++) {
      if (hay[i + j] != needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}
