import '../../models/card_status.dart';
import 'apdu.dart';

/// Bản thay thế khi không có `dart:ffi` (web): PC/SC không dùng được.
class PcscTransport implements ApduTransport {
  PcscTransport._();

  static Future<PcscTransport> open({String? readerHint}) async =>
      throw const PgpCardException(CardStatus.operationNotSupported,
          'PC/SC không khả dụng trên nền tảng này');

  @override
  String get description => 'PC/SC (không khả dụng)';

  @override
  bool get isContactless => false;

  @override
  Future<Never> transmit(_) => throw UnsupportedError('PC/SC');

  @override
  Future<void> close({String? message}) async {}
}
