
import 'package:flutter/services.dart';

import '../../models/card_status.dart';
import 'apdu.dart';

const MethodChannel _channel = MethodChannel('nfcsigner');

/// Transport qua lớp native của plugin (Android, iOS, macOS).
///
/// Native chỉ làm ba việc: mở kết nối (USB nếu có đầu đọc, không thì chờ chạm
/// NFC), chuyển APDU thô, và đóng. Toàn bộ giao thức OpenPGP nằm ở Dart.
///
/// Hợp đồng kênh:
/// - `transportOpen {task, prompt}` → `{handle, kind}`
/// - `transportTransmit {handle, apdu}` → `Uint8List` (data ‖ SW1 ‖ SW2)
/// - `transportClose {handle, message}`
class MethodChannelTransport implements ApduTransport {
  final String _handle;
  final String _kind;
  bool _closed = false;

  MethodChannelTransport._(this._handle, this._kind);

  static Future<MethodChannelTransport> open({String? task, String? prompt}) async {
    try {
      final r = await _channel.invokeMapMethod<String, dynamic>('transportOpen', {
        if (task != null) 'task': task,
        if (prompt != null) 'prompt': prompt,
      });
      final handle = r?['handle'] as String?;
      if (handle == null) {
        throw const PgpCardException(
            CardStatus.noCardFound, 'Không mở được kết nối tới thẻ');
      }
      return MethodChannelTransport._(handle, r?['kind'] as String? ?? 'usb');
    } on PlatformException catch (e) {
      throw _map(e, 'Mở kết nối thẻ');
    } on MissingPluginException {
      throw const PgpCardException(CardStatus.operationNotSupported,
          'Nền tảng này chưa có transport APDU (cần cập nhật lớp native)');
    }
  }

  @override
  String get description => _kind == 'nfc' ? 'NFC' : 'USB';

  @override
  bool get isContactless => _kind == 'nfc';

  @override
  Future<Uint8List> transmit(Uint8List apdu) async {
    if (_closed) {
      throw const PgpCardException(
          CardStatus.communicationError, 'Kết nối thẻ đã đóng');
    }
    try {
      final r = await _channel.invokeMethod<Uint8List>('transportTransmit', {
        'handle': _handle,
        'apdu': apdu,
      });
      if (r == null) {
        throw const PgpCardException(
            CardStatus.communicationError, 'Thẻ không trả lời');
      }
      return r;
    } on PlatformException catch (e) {
      throw _map(e, 'Gửi lệnh tới thẻ');
    }
  }

  @override
  Future<void> close({String? message}) async {
    if (_closed) return;
    _closed = true;
    try {
      await _channel.invokeMethod<void>('transportClose', {
        'handle': _handle,
        if (message != null) 'message': message,
      });
    } catch (_) {
      // Đóng là nỗ lực tốt nhất: thẻ đã rút thì không còn gì để đóng.
    }
  }

  static PgpCardException _map(PlatformException e, String op) {
    final status = switch (e.code) {
      'USER_CANCELED' => CardStatus.userCanceled,
      'NFC_UNAVAILABLE' => CardStatus.nfcUnavailable,
      'NO_CARD' || 'NO_READER' => CardStatus.noCardFound,
      'TAG_NOT_SUPPORTED' => CardStatus.unsupportedCard,
      _ => CardStatus.communicationError,
    };
    return PgpCardException(status, '$op: ${e.message ?? e.code}');
  }
}
