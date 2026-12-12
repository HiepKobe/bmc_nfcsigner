// Kiểm thử trên phần cứng thật qua PC/SC (Windows/Linux).
//
// Mặc định bị bỏ qua. Chạy với thẻ/S-USB đang cắm:
//   NFCSIGNER_LIVE=1 flutter test test/openpgp/pcsc_live_test.dart
// Thêm NFCSIGNER_PIN=<pin> để thử ký và wrap/unwrap (tốn lượt thử nếu sai).
// NFCSIGNER_READER=<chuỗi con tên đầu đọc> để chọn đầu đọc.
@TestOn('linux || windows')
library;

import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:nfcsigner/nfcsigner.dart';
import 'package:nfcsigner/src/openpgp/pcsc_transport.dart';

void main() {
  final env = Platform.environment;
  final live = env['NFCSIGNER_LIVE'] == '1';
  final pin = env['NFCSIGNER_PIN'];

  test('PC/SC: mở thẻ, đọc thông tin, (tuỳ chọn) ký + wrap/unwrap', () async {
    final transport = await PcscTransport.open(readerHint: env['NFCSIGNER_READER']);
    // ignore: avoid_print
    print('Đầu đọc: ${transport.readerName} '
        '(${transport.exclusive ? 'độc quyền' : 'chia sẻ'})');
    final card = await OpenPgpCard.connect(transport: transport);
    try {
      // ignore: avoid_print
      print(card.info);
      for (final slot in CardKeySlot.values) {
        try {
          // ignore: avoid_print
          print('$slot: ${await card.readPublicKey(slot)}');
        } on PgpCardException catch (e) {
          // ignore: avoid_print
          print('$slot: $e');
        }
      }
      if (pin == null) return;

      await card.verifyPin(pin, remember: true);
      final msg = utf8.encode('nfcsigner live test');
      final sig = await card.sign(msg);
      final sigPub = await card.readPublicKey(CardKeySlot.signature);
      expect(sigPub.verify(msg, sig,
          hash: switch (card.info.algorithmOf(CardKeySlot.signature)) {
            EcAlgorithm(:final curve) => curve.defaultHash,
            _ => HashAlgorithm.sha256,
          }), isTrue);

      final decPub = await card.readPublicKey(CardKeySlot.decryption);
      final dek = KeyWrap.generateKey();
      final blob = KeyWrap.wrap(decPub, dek, context: 'nfcsigner/live-test');
      expect(await card.unwrapKey(blob, context: 'nfcsigner/live-test'), dek);
    } finally {
      await card.close();
    }
  }, skip: live ? false : 'Đặt NFCSIGNER_LIVE=1 để chạy trên phần cứng');
}
