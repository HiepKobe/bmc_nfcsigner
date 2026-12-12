import 'package:flutter/foundation.dart';

import '../../models/card_status.dart';
import '../card_prompt.dart';
import 'apdu.dart';
import 'method_channel_transport.dart';
import 'pcsc_transport_stub.dart'
    if (dart.library.ffi) 'pcsc_transport.dart';

/// Chọn transport phù hợp với nền tảng đang chạy.
///
/// | Nền tảng | Transport |
/// |---|---|
/// | Windows, Linux | PC/SC qua `dart:ffi` (WinSCard / pcsclite) |
/// | Android | đầu đọc USB-CCID nếu đang cắm, không thì NFC (IsoDep) |
/// | iOS | đầu đọc USB (TKSmartCard) nếu có, không thì NFC (CoreNFC) |
/// | macOS | CryptoTokenKit (tự đi qua tunnel CCID của S-USB AIO) |
/// | Web | không hỗ trợ |
class CardTransports {
  CardTransports._();

  static Future<ApduTransport> open({
    CardTask task = CardTask.unknown,
    String? prompt,
    String? readerHint,
  }) {
    if (kIsWeb) {
      return Future.error(const PgpCardException(
          CardStatus.operationNotSupported,
          'Trình duyệt không truy cập được thẻ'));
    }
    switch (defaultTargetPlatform) {
      case TargetPlatform.windows:
      case TargetPlatform.linux:
        return PcscTransport.open(readerHint: readerHint);
      case TargetPlatform.android:
      case TargetPlatform.iOS:
      case TargetPlatform.macOS:
        return MethodChannelTransport.open(task: task.name, prompt: prompt);
      case TargetPlatform.fuchsia:
        return Future.error(const PgpCardException(
            CardStatus.operationNotSupported, 'Nền tảng chưa được hỗ trợ'));
    }
  }
}
