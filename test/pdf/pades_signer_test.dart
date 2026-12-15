// Ký PDF (PAdES) truyền thống và ký lai RSA/ECC + ML-DSA.
//
// Chữ ký ML-DSA do MlDsaTestSigner (chỉ dùng cho test) tạo từ seed trong
// fixtures/keys.json; khoá và chứng thư trong đó sinh bằng openssl.
// NFCSIGNER_PDF_OUT=<thư mục> ghi các file đã ký ra để kiểm bằng công cụ khác.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:nfcsigner/nfcsigner.dart';
import 'package:nfcsigner/src/openpgp/bytes.dart';
import 'package:pointycastle/export.dart';

import '../pqc/fake_pqc_applet.dart';
import '../pqc/mldsa_test_signer.dart';

const _dir = 'test/pdf/fixtures';

void main() {
  final fxFile = File('$_dir/keys.json');
  final fx = jsonDecode(fxFile.readAsStringSync()) as Map<String, dynamic>;
  final outDir = Platform.environment['NFCSIGNER_PDF_OUT'];
  final time = DateTime.utc(2026, 12, 12, 13, 0, 0);

  BigInt big(String h) => BigInt.parse(h, radix: 16);
  final rsa = fx['rsa'] as Map<String, dynamic>;
  final rsaCert = Bytes.fromHex(rsa['cert'] as String);
  final rsaKey = RSAPrivateKey(
      big(rsa['n'] as String), big(rsa['d'] as String), big(rsa['p'] as String), big(rsa['q'] as String));
  Future<Uint8List> rsaSign(Uint8List digest) async {
    final engine = PKCS1Encoding(RSAEngine())
      ..init(true, PrivateKeyParameter<RSAPrivateKey>(rsaKey));
    return engine.process(HashAlgorithm.forDigestLength(digest.length).digestInfo(digest));
  }

  final ec = fx['ec'] as Map<String, dynamic>;
  final ecCert = Bytes.fromHex(ec['cert'] as String);
  final ecKey = ECPrivateKey(big(ec['d'] as String), ECDomainParameters('secp384r1'));
  Future<Uint8List> ecSign(Uint8List digest) async {
    final signer = ECDSASigner(null, HMac(SHA384Digest(), 128))
      ..init(true, PrivateKeyParameter<ECPrivateKey>(ecKey));
    final s = signer.generateSignature(digest) as ECSignature;
    return Bytes.concat([Bytes.bigIntToBytes(s.r, 48), Bytes.bigIntToBytes(s.s, 48)]);
  }

  final ml = fx['mldsa'] as Map<String, dynamic>;
  final mlSigners = {
    for (final p in MlDsaParameterSet.values)
      p: MlDsaTestSigner(p, Bytes.fromHex(ml['seed'] as String))
  };
  PdfMlDsaSigner mlDsa(MlDsaParameterSet p) => PdfMlDsaSigner(
        publicKey: MlDsaPublicKey(p, Bytes.fromHex((ml['pk'] as Map)['${p.id}'] as String)),
        sign: (message, context) async =>
            mlSigners[p]!.sign(message, context: context),
      );

  test('bộ ký ML-DSA của test sinh đúng khoá công khai (openssl)', () {
    for (final p in MlDsaParameterSet.values) {
      expect(Bytes.hex(mlSigners[p]!.publicKey), (ml['pk'] as Map)['${p.id}']);
    }
  });

  Uint8List load(String name) => File('$_dir/$name').readAsBytesSync();
  void save(String name, Uint8List bytes) {
    if (outDir != null) File('$outDir/$name').writeAsBytesSync(bytes);
  }

  const info = PdfSignatureInfo(reason: 'Ký duyệt văn bản', location: 'Hà Nội');
  PdfSignatureInfo at(DateTime t, {int page = 1}) => PdfSignatureInfo(
      reason: info.reason, location: info.location, signingTime: t, page: page);

  Future<Uint8List> hybridRsa(Uint8List pdf, MlDsaParameterSet p) => PdfSigner.sign(
      pdf: pdf, certificate: rsaCert, signDigest: rsaSign, mlDsa: mlDsa(p), info: at(time));

  for (final p in MlDsaParameterSet.values) {
    test('ký lai RSA-2048 + ${p.label}, PDF có bảng xref thường', () async {
      final pdf = load('classic.pdf');
      final signed = await hybridRsa(pdf, p);
      save('hybrid_rsa_${p.id}.pdf', signed);
      expect(signed.sublist(0, pdf.length), pdf, reason: 'bản gốc phải giữ nguyên');
      final c = PdfSignatureVerifier.verify(signed).single;
      expect(c.error, isNull);
      expect(c.classicalValid, isTrue);
      expect(c.pqc, PdfPqcStatus.valid);
      expect(c.hybridValid, isTrue);
      expect(c.coversWholeFile, isTrue);
      expect(c.signerCommonName, 'Nguyễn Văn Thử');
      expect(c.mlDsaKey!.parameterSet, p);
      expect(c.certificate, rsaCert);
    });
  }

  test('ký lai ECDSA P-384 + ML-DSA-65, PDF dùng xref stream và object stream',
      () async {
    final pdf = load('objstm.pdf');
    final signed = await PdfSigner.sign(
        pdf: pdf,
        certificate: ecCert,
        signDigest: ecSign,
        mlDsa: mlDsa(MlDsaParameterSet.mlDsa65),
        info: at(time, page: 2));
    save('hybrid_ec_65.pdf', signed);
    final c = PdfSignatureVerifier.verify(signed).single;
    expect(c.error, isNull);
    expect(c.hybridValid, isTrue);
    expect(c.coversWholeFile, isTrue);
    expect(c.signerCommonName, 'EC Signer');
    // File sau khi ký vẫn đọc được bằng chính bộ đọc này.
    expect(RegExp(r'/Type\s*/XRef').hasMatch(latin1.decode(signed)), isTrue);
  });

  test('không có ML-DSA thì là PAdES truyền thống', () async {
    final signed = await PdfSigner.sign(
        pdf: load('classic.pdf'), certificate: rsaCert, signDigest: rsaSign, info: at(time));
    save('classical_rsa.pdf', signed);
    final c = PdfSignatureVerifier.verify(signed).single;
    expect(c.classicalValid, isTrue);
    expect(c.pqc, PdfPqcStatus.absent);
    expect(c.hybridValid, isFalse);
  });

  test('sửa tài liệu, sửa chữ ký ML-DSA, gỡ chữ ký ML-DSA đều bị phát hiện',
      () async {
    final signed = await hybridRsa(load('classic.pdf'), MlDsaParameterSet.mlDsa87);

    final doc = Uint8List.fromList(signed);
    doc[20] ^= 1;
    final c1 = PdfSignatureVerifier.verify(doc).single;
    expect(c1.classicalValid, isFalse);
    expect(c1.pqc, PdfPqcStatus.valid,
        reason: 'ML-DSA ký signedAttrs; tài liệu sai thì phần truyền thống báo');
    expect(c1.hybridValid, isFalse);

    // Một byte giữa chữ ký ML-DSA (gần cuối CMS).
    final text = latin1.decode(signed);
    final start = text.lastIndexOf('/Contents <') + 11;
    final end = text.indexOf('>', start);
    final cmsHexLen = text.substring(start, end).replaceAll(RegExp(r'0+$'), '').length;
    final pq = Uint8List.fromList(signed);
    final pos = start + cmsHexLen - 200;
    pq[pos] = pq[pos] == 0x41 ? 0x42 : 0x41;
    final c2 = PdfSignatureVerifier.verify(pq).single;
    expect(c2.classicalValid, isTrue);
    expect(c2.pqc, PdfPqcStatus.invalid);

    // Đổi OID của thuộc tính không ký: coi như chữ ký ML-DSA đã bị gỡ.
    final oid = Bytes.hex(PdfSigner.signatureAttributeOid).toUpperCase();
    final at = text.lastIndexOf(oid);
    expect(at, greaterThan(start));
    final stripped = Uint8List.fromList(signed);
    stripped[at + oid.length - 1] = 0x33; // …02 → …03
    final c3 = PdfSignatureVerifier.verify(stripped).single;
    expect(c3.classicalValid, isTrue);
    expect(c3.pqc, PdfPqcStatus.stripped);
  });

  test('ký thêm lần hai: chữ ký đầu vẫn đúng', () async {
    final once = await hybridRsa(load('objstm.pdf'), MlDsaParameterSet.mlDsa44);
    final twice = await PdfSigner.sign(
        pdf: once,
        certificate: ecCert,
        signDigest: ecSign,
        info: at(time.add(const Duration(minutes: 5))));
    save('two_signatures.pdf', twice);
    final checks = PdfSignatureVerifier.verify(twice);
    expect(checks, hasLength(2));
    expect(checks[0].hybridValid, isTrue);
    expect(checks[0].coversWholeFile, isFalse);
    expect(checks[1].classicalValid, isTrue);
    expect(checks[1].coversWholeFile, isTrue);
  });

  test('chứng thư không phải của khoá ký thì từ chối', () async {
    await expectLater(
        PdfSigner.sign(
            pdf: load('classic.pdf'),
            certificate: rsaCert,
            signDigest: (d) async => Uint8List(256),
            info: at(time)),
        throwsA(isA<PgpCardException>()
            .having((e) => e.status, 'status', CardStatus.integrityError)));
  });

  test('trang không tồn tại, file không phải PDF', () async {
    await expectLater(
        PdfSigner.sign(
            pdf: load('classic.pdf'),
            certificate: rsaCert,
            signDigest: rsaSign,
            info: at(time, page: 3)),
        throwsA(isA<ArgumentError>()));
    await expectLater(
        PdfSigner.sign(
            pdf: Uint8List.fromList(utf8.encode('không phải PDF')),
            certificate: rsaCert,
            signDigest: rsaSign),
        throwsA(isA<PdfFormatException>()));
  });

  // ─── Thuần ML-DSA theo RFC 9882, chứng thư X.509 ML-DSA (RFC 9881) ───

  final mlCerts = (ml['certs'] as Map).map(
      (k, v) => MapEntry(k as String, Bytes.fromHex(v as String)));

  for (final p in MlDsaParameterSet.values) {
    test('ký thuần ${p.label} theo RFC 9882', () async {
      final cert = mlCerts['self${p.id}']!;
      final signer = mlDsa(p);
      final signed = await PdfSigner.signMlDsa(
          pdf: load(p.id == 65 ? 'objstm.pdf' : 'classic.pdf'),
          certificate: cert,
          sign: (m, ctx) {
            expect(ctx, isEmpty, reason: 'RFC 9882: context rỗng');
            return signer.sign(m, ctx);
          },
          info: at(time));
      save('mldsa_${p.id}.pdf', signed);
      final c = PdfSignatureVerifier.verify(signed).single;
      expect(c.error, isNull);
      expect(c.signatureValid, isTrue);
      expect(c.algorithm, p.label);
      expect(c.isPureMlDsa, isTrue);
      expect(c.postQuantumValid, isTrue);
      expect(c.classicalValid, isFalse);
      expect(c.hybridValid, isFalse);
      expect(c.coversWholeFile, isTrue);
      expect(c.signerCommonName, 'Người ký ML-DSA-${p.id}');
      expect(c.mlDsaKey!.keyIdHex, signer.publicKey.keyIdHex);

      final bad = Uint8List.fromList(signed);
      bad[20] ^= 1;
      expect(PdfSignatureVerifier.verify(bad).single.signatureValid, isFalse);
    });
  }

  test('thiết bị giữ chứng thư: nạp, đọc lại, ký PDF không cần truyền chứng thư', () async {
    const p = MlDsaParameterSet.mlDsa87;
    final signer = mlDsa(p);
    final cert = mlCerts['self87']!;
    final pdf = load('classic.pdf');
    // Chữ ký mẫu cho đúng nội dung này, để thiết bị giả trả lại.
    late Uint8List message, signature;
    final expected = await PdfSigner.signMlDsa(
        pdf: pdf,
        certificate: cert,
        sign: (m, ctx) async {
          message = m;
          return signature = await signer.sign(m, ctx);
        },
        info: at(time));

    final fake = FakePqcApplet()..setKey(p, signer.publicKey.bytes);
    fake.addVector(message, const [], signature);
    final card = await PqcCard.connect(transport: fake);
    expect(await card.readCertificate(), isNull);
    await expectLater(
        PdfSigner.signMlDsaWithCard(pqc: card, pdf: pdf, pin: '123456', info: at(time)),
        throwsA(isA<PgpCardException>()
            .having((e) => e.status, 'status', CardStatus.operationNotSupported)));

    await card.writeCertificate(cert, adminPin: '12345678');
    expect(fake.hasElevatedRights, isFalse);
    expect(await card.readCertificate(), cert);
    final signed = await PdfSigner.signMlDsaWithCard(
        pqc: card, pdf: pdf, pin: '123456', info: at(time));
    expect(signed, expected);
    expect(PdfSignatureVerifier.verify(signed).single.signatureValid, isTrue);

    // Chứng thư truyền vào mà không phải của khoá trong thiết bị thì bị từ chối.
    await expectLater(
        PdfSigner.signMlDsaWithCard(
            pqc: card, pdf: pdf, certificate: mlCerts['ee65']!, pin: '123456'),
        throwsA(isA<PgpCardException>()));
    await card.close();
  });

  test('ký thuần ML-DSA với chứng thư do CA ML-DSA cấp, kèm chuỗi', () async {
    final signed = await PdfSigner.signMlDsa(
        pdf: load('classic.pdf'),
        certificate: mlCerts['ee65']!,
        chain: [mlCerts['ca87']!],
        sign: mlDsa(MlDsaParameterSet.mlDsa65).sign,
        info: at(time));
    save('mldsa_65_chain.pdf', signed);
    final c = PdfSignatureVerifier.verify(signed).single;
    expect(c.signatureValid, isTrue);
    expect(c.signerCommonName, 'Trần Thị Hậu Lượng Tử');
    final ee = X509Certificate(c.certificate!);
    expect(ee.verifySignature(X509Certificate(mlCerts['ca87']!)), isTrue);
  });

  test('chứng thư sai loại khoá hoặc sai khoá bị từ chối', () async {
    expect(
        () => PdfSigner.signMlDsa(
            pdf: load('classic.pdf'),
            certificate: rsaCert,
            sign: mlDsa(MlDsaParameterSet.mlDsa87).sign),
        throwsArgumentError);
    expect(
        () => PdfSigner.sign(
            pdf: load('classic.pdf'),
            certificate: mlCerts['self87']!,
            signDigest: rsaSign),
        throwsArgumentError);
    // Chứng thư ML-DSA-87 của CA, nhưng người ký giữ khoá khác.
    await expectLater(
        PdfSigner.signMlDsa(
            pdf: load('classic.pdf'),
            certificate: mlCerts['ca87']!,
            sign: (m, c) async => Uint8List(4627),
            info: at(time)),
        throwsA(isA<PgpCardException>()
            .having((e) => e.status, 'status', CardStatus.integrityError)));
  });

  group('X509Certificate', () {
    test('chứng thư ML-DSA: trường, khoá, chữ ký tự ký', () {
      for (final p in MlDsaParameterSet.values) {
        final c = X509Certificate(mlCerts['self${p.id}']!);
        expect(c.isMlDsa, isTrue);
        expect(c.classicalPublicKey, isNull);
        expect(c.mlDsaPublicKey!.parameterSet, p);
        expect(Bytes.hex(c.mlDsaPublicKey!.bytes), (ml['pk'] as Map)['${p.id}']);
        expect(c.subjectCommonName, 'Người ký ML-DSA-${p.id}');
        expect(c.isSelfIssued, isTrue);
        expect(c.serialNumber, BigInt.from(1000 + p.id));
        expect(c.notBefore, DateTime.utc(2026, 1, 1));
        expect(c.notAfter, DateTime.utc(2036, 1, 1));
        expect(c.isValidAt(DateTime.utc(2030)), isTrue);
        expect(c.isValidAt(DateTime.utc(2040)), isFalse);
        expect(c.verifySignature(c), isTrue);
      }
    });

    test('chuỗi CA ML-DSA-87 → người dùng ML-DSA-65', () {
      final ca = X509Certificate(mlCerts['ca87']!);
      final ee = X509Certificate(mlCerts['ee65']!);
      expect(ca.verifySignature(ca), isTrue);
      expect(ee.isSelfIssued, isFalse);
      expect(ee.issuerCommonName, 'Test ML-DSA Root CA');
      expect(ee.verifySignature(ca), isTrue);
      expect(ee.verifySignature(ee), isFalse);
      expect(ca.verifySignature(ee), isFalse);
      // Sửa một byte trong phần được ký.
      final t = Uint8List.fromList(ee.der);
      t[t.length - 5000] ^= 1;
      expect(X509Certificate(t).verifySignature(ca), isFalse);
    });

    test('chứng thư RSA và EC, PEM', () {
      final r = X509Certificate(rsaCert);
      expect(r.isMlDsa, isFalse);
      expect(r.classicalPublicKey, isA<RsaCardPublicKey>());
      expect(r.verifySignature(r), isTrue);
      final e = X509Certificate(ecCert);
      expect(e.classicalPublicKey, isA<EcCardPublicKey>());
      expect(e.verifySignature(e), isTrue);
      expect(e.verifySignature(r), isFalse);

      final pem = '-----BEGIN CERTIFICATE-----\n'
          '${base64.encode(mlCerts['self44']!)}\n-----END CERTIFICATE-----\n';
      final p = X509Certificate.parse(utf8.encode(pem));
      expect(p.der, mlCerts['self44']);
      expect(X509Certificate.parse(ecCert).der, ecCert);
      expect(() => X509Certificate.parse(utf8.encode('abc')),
          throwsFormatException);
      expect(() => X509Certificate(Uint8List.fromList([0x30, 0x03, 1, 2, 3])),
          throwsFormatException);
    });
  });
}
