import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:nfcsigner/nfcsigner.dart';

import 'test_ec.dart';
import 'test_rsa.dart';

void main() {
  final abcDigestInfo = CryptoUtils.createSha256DigestInfo(Uint8List.fromList('abc'.codeUnits));

  test('đọc khóa công khai RSA và EC từ chứng thư', () {
    final rsa = PublicKeyInfo.fromCertificate(b64(testCertB64));
    expect(rsa.algorithm, PublicKeyAlgorithm.rsa);
    expect(rsa.keySizeBits, 2048);
    expect(rsa.rsaExponent, BigInt.from(65537));
    expect(rsa.encoded[0], 0x30);

    final p256 = PublicKeyInfo.fromCertificate(b64(testEcP256CertB64));
    expect(p256.algorithm, PublicKeyAlgorithm.ec);
    expect(p256.ecCurve, EcCurve.p256);
    expect(p256.keySizeBits, 256);
    expect(p256.ecPoint!.length, 65);

    expect(PublicKeyInfo.fromCertificate(b64(testEcP384CertB64)).ecCurve, EcCurve.p384);
  });

  test('tham số đường cong: điểm sinh nằm trên đường cong', () {
    for (final c in [EcCurve.p256, EcCurve.p384]) {
      expect(c.isOnCurve(c.gx, c.gy), isTrue, reason: c.name);
      expect(c.isOnCurve(c.gx, c.gy + BigInt.one), isFalse, reason: c.name);
    }
  });

  test('xác minh chữ ký ECDSA do openssl tạo (P-256, P-384)', () {
    for (final (cert, sig) in [
      (testEcP256CertB64, testEcP256OpensslSigB64),
      (testEcP384CertB64, testEcP384OpensslSigB64),
    ]) {
      final der = b64(sig);
      expect(
          SignatureVerifier.verify(
              certificate: b64(cert), digestInfo: abcDigestInfo, signature: der),
          isTrue);
      // Dạng r||s cũng được chấp nhận.
      final len = PublicKeyInfo.fromCertificate(b64(cert)).ecCurve!.byteLength;
      expect(
          SignatureVerifier.verify(
              certificate: b64(cert),
              digestInfo: abcDigestInfo,
              signature: EcdsaSignature.derToRaw(der, len)),
          isTrue);
      // Sai dữ liệu → từ chối.
      final other = CryptoUtils.createSha256DigestInfo(Uint8List.fromList('abd'.codeUnits));
      expect(
          SignatureVerifier.verify(certificate: b64(cert), digestInfo: other, signature: der),
          isFalse);
    }
    // Chứng thư khác khóa → từ chối.
    expect(
        SignatureVerifier.verify(
            certificate: b64(testEcP384CertB64),
            digestInfo: abcDigestInfo,
            signature: b64(testEcP256OpensslSigB64)),
        isFalse);
  });

  test('ký ECDSA của test khớp bộ xác minh; rác không làm lỗi', () {
    final sig = testEcdsaSign(abcDigestInfo);
    final cert = b64(testEcP256CertB64);
    expect(SignatureVerifier.verify(certificate: cert, digestInfo: abcDigestInfo, signature: sig),
        isTrue);
    expect(
        SignatureVerifier.verify(
            certificate: cert, digestInfo: abcDigestInfo, signature: Uint8List.fromList([1, 2, 3])),
        isFalse);
  });

  test('r||s ⇄ DER, kể cả số có bit cao và số 0 đầu', () {
    final raw = Uint8List(64)
      ..[0] = 0x80
      ..[32] = 0x00
      ..[33] = 0x01
      ..[63] = 0x05;
    final der = EcdsaSignature.rawToDer(raw);
    expect(der[2], 0x02);
    expect(der[3], 33, reason: 'r có bit cao → thêm byte 00');
    expect(EcdsaSignature.derToRaw(der, 32), raw);
  });

  test('RSA vẫn xác minh như trước', () {
    expect(
        SignatureVerifier.verify(
            certificate: b64(testCertB64),
            digestInfo: abcDigestInfo,
            signature: testRsaSign(abcDigestInfo)),
        isTrue);
  });
}
