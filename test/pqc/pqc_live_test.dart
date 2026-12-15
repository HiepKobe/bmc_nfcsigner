// Thử trên S-USB Pro thật (Windows/Linux, firmware có applet PQC, đã sinh khoá
// bằng công cụ cấp phát):
//
//   NFCSIGNER_LIVE_PQC=1 flutter test test/pqc/pqc_live_test.dart
//   NFCSIGNER_LIVE_PQC=1 NFCSIGNER_PIN=123456 flutter test test/pqc/pqc_live_test.dart
//
// Không có NFCSIGNER_PIN thì ký bằng vân tay (chạm cảm biến khi được nhắc);
// có thì ký bằng PIN (sai PIN mất một lượt thử).
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:nfcsigner/nfcsigner.dart';

void main() {
  final env = Platform.environment;
  final live = env['NFCSIGNER_LIVE_PQC'] == '1';
  final pin = env['NFCSIGNER_PIN'];
  final reader = env['NFCSIGNER_READER'];

  test('ML-DSA trên S-USB Pro thật', () async {
    final card = await PqcCard.connect(
        readerHint: reader,
        // ignore: avoid_print
        onFingerprint: (p) => print('>>> ${p.message}'));
    try {
      final st = await card.readStatus();
      // ignore: avoid_print
      print(st);
      final key = await card.getPublicKey();
      expect(key.parameterSet, st.parameterSet);

      final message = utf8.encode('nfcsigner ML-DSA ${DateTime.now()}');
      final context = utf8.encode('nfcsigner-live');
      final sw = Stopwatch()..start();
      final sig = pin == null
          ? await card.signWithFingerprint(message, context: context)
          : await card.sign(message, pin: pin, context: context);
      // ignore: avoid_print
      print('${key.parameterSet.label}: chữ ký ${sig.length} byte, '
          '${sw.elapsedMilliseconds} ms (gồm đọc khoá, chạm và tự kiểm)');
      expect(sig.length, key.parameterSet.signatureLength);
      expect(key.verify(message, sig, context: context), isTrue);
      expect(key.verify(message, sig), isFalse);
      expect((await card.readStatus()).signatureCount, st.signatureCount + 1);
    } finally {
      await card.close();
    }
  }, skip: live ? false : 'đặt NFCSIGNER_LIVE_PQC=1 để chạy với S-USB Pro thật',
      timeout: const Timeout(Duration(minutes: 2)));
}
