// API Nfcsigner.signPdfHybridMlDsa / signPdfWithMlDsa / getMlDsaStatus qua kênh
// native giả, với S-USB Pro giả lập có cả hai applet (OpenPGP vân tay và PQC).
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:nfcsigner/nfcsigner.dart';
import 'package:nfcsigner/src/openpgp/bytes.dart';
import 'package:pointycastle/export.dart' show RSAPrivateKey, RSAPublicKey;

import 'openpgp/fake_openpgp_card.dart';
import 'pqc/fake_pqc_applet.dart';
import 'pqc/mldsa_test_signer.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('nfcsigner');
  const param = MlDsaParameterSet.mlDsa65;

  final fx = jsonDecode(File('test/pdf/fixtures/keys.json').readAsStringSync()) as Map;
  final pdf = File('test/pdf/fixtures/classic.pdf').readAsBytesSync();
  final rsa = fx['rsa'] as Map;
  BigInt big(String k) => BigInt.parse(rsa[k] as String, radix: 16);
  final rsaKey = FakeRsaKey(RSAPrivateKey(big('n'), big('d'), big('p'), big('q')),
      RSAPublicKey(big('n'), BigInt.from(65537)));
  final rsaCert = Bytes.fromHex(rsa['cert'] as String);
  final mlCert = Bytes.fromHex((fx['mldsa']['certs'] as Map)['self65'] as String);
  final mlSigner =
      MlDsaTestSigner(param, Bytes.fromHex(fx['mldsa']['seed'] as String));

  late FakeOpenPgpCard card;
  late FakePqcApplet pqc;
  late List<FingerprintPrompt> prompts;
  late int open, opened;

  setUp(() {
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    card = FakeOpenPgpCard(
        keys: {CardKeySlot.signature: rsaKey}, fingerprint: FakeFingerprint(mask: 1));
    card.certificates[CardKeySlot.signature] = rsaCert;
    pqc = FakePqcApplet()
      ..setKey(param, mlSigner.publicKey)
      ..signMu = mlSigner.signMu
      ..certificate = mlCert;
    prompts = [];
    open = opened = 0;
    ApduTransport? selected;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
      switch (call.method) {
        case 'transportOpen':
          expect(open, 0, reason: 'mỗi lúc chỉ mở một kết nối');
          open++;
          opened++;
          return {'handle': 'h$opened', 'kind': 'usb'};
        case 'transportTransmit':
          final apdu = (call.arguments as Map)['apdu'] as Uint8List;
          if (apdu[1] == 0xA4) {
            final aid = Bytes.hex(apdu.sublist(5, 5 + apdu[4]));
            selected = aid == Bytes.hex(FakePqcApplet.aid) ? pqc : card;
          }
          return selected!.transmit(apdu);
        case 'transportClose':
          open--;
          return null;
      }
      throw MissingPluginException();
    });
  });

  tearDown(() {
    debugDefaultTargetPlatformOverride = null;
    expect(open, 0, reason: 'kết nối phải được đóng, kể cả khi lỗi');
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, null);
  });

  void save(String name, Uint8List bytes) {
    final dir = Platform.environment['NFCSIGNER_PDF_OUT'];
    if (dir != null) File('$dir/$name').writeAsBytesSync(bytes);
  }

  test('đọc trạng thái ML-DSA', () async {
    final r = await Nfcsigner.getMlDsaStatus();
    expect(r.isSuccess, isTrue, reason: r.message);
    expect(r.data!.parameterSet, param);
    expect(r.data!.canSignWithFinger, isTrue);
  });

  test('ký lai bằng vân tay: hai lần chạm, có hình hiển thị', () async {
    final r = await Nfcsigner.signPdfHybridMlDsa(
      pdfBytes: pdf,
      reason: 'Duyệt',
      location: 'Hà Nội',
      signatureConfig: const PdfSignatureConfig(
          signerName: 'Nguyễn Văn A', x: 20, y: 30, width: 160, height: 50),
      onFingerprint: prompts.add,
    );
    expect(r.isSuccess, isTrue, reason: r.message);
    save('api_hybrid.pdf', r.data!);
    expect(prompts.map((p) => p.step),
        [FingerprintStep.touchToSign, FingerprintStep.touchToSign]);
    final c = PdfSignatureVerifier.verify(r.data!).single;
    expect(c.hybridValid, isTrue);
    expect(c.coversWholeFile, isTrue);
    expect(c.certificate, rsaCert);
    final text = latin1.decode(r.data!);
    expect(text, contains('/SubFilter /ETSI.CAdES.detached'));
    expect(text, contains('/Rect [20 30 180 80]'));
    expect(text, contains('/AP <<'));
  });

  test('ký lai bằng PIN: hai applet có PIN riêng', () async {
    pqc.pin = '654321';
    final wrong = await Nfcsigner.signPdfHybridMlDsa(pdfBytes: pdf, pin: '123456');
    expect(wrong.status, CardStatus.authError);
    expect(wrong.retriesLeft, 2);
    expect(wrong.message, 'Xác thực PIN ML-DSA: sai PIN, còn 2 lần thử');

    // Sai PIN của thẻ: câu báo không nhắc ML-DSA, applet ML-DSA không mất lượt.
    final wrongCard = await Nfcsigner.signPdfHybridMlDsa(
        pdfBytes: pdf, pin: '000000', mlDsaPin: '654321');
    expect(wrongCard.message, 'Xác thực PIN: sai PIN, còn 2 lần thử');
    expect((await Nfcsigner.getMlDsaStatus()).data!.pinTriesLeft, 2);

    final r = await Nfcsigner.signPdfHybridMlDsa(
        pdfBytes: pdf, pin: '123456', mlDsaPin: '654321', onFingerprint: prompts.add);
    expect(r.isSuccess, isTrue, reason: r.message);
    expect(prompts, isEmpty);
    expect(PdfSignatureVerifier.verify(r.data!).single.hybridValid, isTrue);
  });

  test('ký thuần ML-DSA: chứng thư lấy từ thiết bị', () async {
    final r = await Nfcsigner.signPdfWithMlDsa(
        pdfBytes: pdf, onFingerprint: prompts.add);
    expect(r.isSuccess, isTrue, reason: r.message);
    save('api_mldsa.pdf', r.data!);
    expect(prompts, hasLength(1));
    final c = PdfSignatureVerifier.verify(r.data!).single;
    expect(c.isPureMlDsa, isTrue);
    expect(c.signatureValid, isTrue);
    expect(c.algorithm, 'ML-DSA-65');
  });

  test('lỗi trả qua ServiceResult, không ném', () async {
    pqc.nextTouch = false;
    final noMatch = await Nfcsigner.signPdfWithMlDsa(pdfBytes: pdf);
    expect(noMatch.fingerprintFailure, FingerprintFailure.noMatch);
    expect(noMatch.retriesLeft, 4);

    pqc.enrolled = false;
    final notEnrolled = await Nfcsigner.signPdfWithMlDsa(pdfBytes: pdf);
    expect(notEnrolled.fingerprintFailure, FingerprintFailure.notEnrolled);

    pqc.certificate = null;
    final noCert = await Nfcsigner.signPdfWithMlDsa(pdfBytes: pdf, pin: '123456');
    expect(noCert.status, CardStatus.operationNotSupported);

    for (final bad in [
      await Nfcsigner.signPdfWithMlDsa(
          pdfBytes: pdf, pin: '123456', certificate: Uint8List.fromList([1, 2, 3])),
      await Nfcsigner.signPdfWithMlDsa(
          pdfBytes: pdf, pin: '123456', certificate: rsaCert),
      await Nfcsigner.signPdfWithMlDsa(
          pdfBytes: Uint8List(10), pin: '123456', certificate: mlCert),
      await Nfcsigner.signPdfWithMlDsa(
          pdfBytes: pdf,
          pin: '123456',
          certificate: mlCert,
          signatureConfig: const PdfSignatureConfig(pageNumber: 99)),
    ]) {
      expect(bad.status, CardStatus.invalidParameters, reason: bad.message);
    }

    pqc.present = false;
    final noApplet = await Nfcsigner.getMlDsaStatus();
    expect(noApplet.status, CardStatus.appletNotSelected);
  });

  test('PdfSignatureVerifier kiểm được chữ ký PDF của các API ký cũ', () async {
    final r = await Nfcsigner.signPdfWithFingerprint(pdfBytes: pdf);
    expect(r.isSuccess, isTrue, reason: r.message);
    final c = PdfSignatureVerifier.verify(r.data!).single;
    expect(c.classicalValid, isTrue);
    expect(c.algorithm, 'RSA-2048');
    expect(c.pqc, PdfPqcStatus.absent);
  });
}
