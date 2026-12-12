// Ký bằng vân tay trên S-USB Pro thật qua PC/SC (Windows/Linux).
//
// Cần: firmware bmc_susb_pro_fw_fp, applet smartpgp_fp trên thẻ. Mặc định bỏ qua.
//   NFCSIGNER_LIVE_FP=1 flutter test test/openpgp/fingerprint_live_test.dart
// Biến tuỳ chọn:
//   NFCSIGNER_PIN=<pin người dùng>   đăng ký vân tay nếu thẻ chưa có ngón
//   NFCSIGNER_ADMIN=<pin quản trị>   ghép cặp thẻ với S-USB đang cắm nếu chưa ghép
//   NFCSIGNER_READER=<chuỗi con tên đầu đọc>
// Người chạy phải chạm cảm biến khi được nhắc (in ra màn hình).
@TestOn('linux || windows')
@Timeout(Duration(minutes: 5))
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:nfcsigner/nfcsigner.dart';
import 'package:nfcsigner/src/openpgp/pcsc_transport.dart';

void main() {
  final env = Platform.environment;
  final live = env['NFCSIGNER_LIVE_FP'] == '1';

  test('S-USB Pro: (ghép cặp) → (đăng ký) → ký, giải mã, xác thực bằng vân tay', () async {
    final transport = await PcscTransport.open(readerHint: env['NFCSIGNER_READER']);
    // ignore: avoid_print
    void say(Object? o) => print(o);
    say('Đầu đọc: ${transport.readerName}');
    final card = await OpenPgpCard.connect(
      transport: transport,
      aid: OpenPgpCard.bmcFingerprintAid,
      onFingerprint: (p) => say('  >>> ${p.message}'),
    );
    try {
      say(card.info);
      var fp = card.fingerprintStatus;
      expect(fp, isNotNull, reason: 'applet smartpgp_fp chưa có trên thẻ?');
      say(fp);

      final admin = env['NFCSIGNER_ADMIN'];
      if (!fp!.paired && admin != null) {
        fp = await card.pairWithDevice(adminPin: admin);
        say('Đã ghép cặp với S-USB: $fp');
      }
      final pin = env['NFCSIGNER_PIN'];
      if (!fp.isEnrolled && pin != null) {
        fp = await card.enrollFingerprint(pin: pin);
        say('Đã đăng ký: $fp');
        // chữ ký đầu dùng PIN vừa nhập, bằng sign() như applet cũ
        await card.sign(utf8.encode('chữ ký đầu bằng PIN'));
      }
      expect(fp.canSignWithFinger, isTrue,
          reason: 'cần ghép cặp + đăng ký (đặt NFCSIGNER_ADMIN / NFCSIGNER_PIN)');

      final msg = utf8.encode('nfcsigner fingerprint live test');
      final t0 = DateTime.now();
      final sig = await card.signWithFingerprint(msg); // tự kiểm bằng khoá công khai
      say('Ký bằng vân tay: ${sig.length} byte, '
          '${DateTime.now().difference(t0).inMilliseconds} ms');
      expect((await card.readPublicKey(CardKeySlot.signature)).verify(msg, sig),
          isTrue);

      // Giải mã + xác thực bằng cùng ngón (bỏ qua khe chưa có khoá)
      if (card.info.algorithmOf(CardKeySlot.decryption) is! UnknownAlgorithm) {
        final pub = await card.readPublicKey(CardKeySlot.decryption);
        final dek = Uint8List.fromList(List.generate(32, (i) => 255 - i));
        final blob = KeyWrap.wrap(pub, dek, context: 'nfcsigner/live');
        final out = await card.unwrapKeyWithFingerprint(blob, context: 'nfcsigner/live');
        expect(out, dek);
        say('Giải mã bằng vân tay: OK');
      }
      if (card.info.algorithmOf(CardKeySlot.authentication) is! UnknownAlgorithm) {
        await card.authenticateWithFingerprint(HashAlgorithm.sha256.hash(msg));
        say('Xác thực bằng vân tay: OK');
      }
      final cert = await card.readCertificate(CardKeySlot.signature);
      say('Chứng thư khe ký: ${cert == null ? 'chưa có' : '${cert.length} byte'}');
    } finally {
      await card.close();
    }
  }, skip: live ? false : 'Đặt NFCSIGNER_LIVE_FP=1 để chạy trên S-USB Pro');
}
