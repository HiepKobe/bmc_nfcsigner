import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:nfcsigner/nfcsigner.dart';
import 'package:nfcsigner/src/pdf/pdf_document.dart';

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
}
