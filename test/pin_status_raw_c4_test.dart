import 'dart:typed_data';
import 'package:flutter_test/flutter_test.dart';
import 'package:nfcsigner/nfcsigner.dart';

import 'openpgp/fake_openpgp_card.dart';

/// Bọc thẻ giả, thay câu trả lời của GET DATA 00C4.
class _C4Transport implements ApduTransport {
  _C4Transport(this.inner, this.c4);
  final ApduTransport inner;
  final List<int> c4;
  @override
  Future<Uint8List> transmit(Uint8List apdu) async =>
      apdu[1] == 0xCA && apdu[2] == 0x00 && apdu[3] == 0xC4
          ? Uint8List.fromList([...c4, 0x90, 0x00])
          : await inner.transmit(apdu);
  @override
  dynamic noSuchMethod(Invocation i) =>
      i.memberName == #close ? Future<void>.value() : super.noSuchMethod(i);
}

void main() {
  const raw = {
    'PW1 một chữ ký (00)': [0x00, 0x7F, 0x7F, 0x7F, 3, 0, 3],
    'PW1 nhiều chữ ký (01)': [0x01, 0x7F, 0x7F, 0x7F, 3, 0, 3],
    'độ dài 32 (20)': [0x00, 0x20, 0x20, 0x20, 3, 0, 3],
  };
  raw.forEach((name, c4) {
    for (final tagged in [false, true]) {
      test('readPinStatus: $name, ${tagged ? 'có' : 'không'} tag', () async {
        final card = await OpenPgpCard.connect(
            aid: OpenPgpCard.bmcFingerprintAid,
            transport: _C4Transport(
                FakeOpenPgpCard(keys: {}, fingerprint: FakeFingerprint(mask: 1)), tagged ? [0xC4, 7, ...c4] : c4));
        final st = await card.readPinStatus();
        expect(st.userRetries, 3);
        expect(st.adminRetries, 3);
        expect(st.singleUseForSigning, c4[0] == 0);
      });
    }
  });

  test('FingerprintToken.readPinStatus trả ServiceResult, không ném', () async {
    final r = await FingerprintToken.run((t) => t.readPinStatus(),
        transport: _C4Transport(
            FakeOpenPgpCard(keys: {}, fingerprint: FakeFingerprint(mask: 1)),
            raw.values.first));
    expect(r.isSuccess, isTrue, reason: r.message);
    expect(r.data!.userRetries, 3);
  });
}
