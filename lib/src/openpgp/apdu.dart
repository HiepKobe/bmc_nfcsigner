import 'dart:typed_data';

import '../../models/card_status.dart';
import 'bytes.dart';

/// Kênh gửi APDU thô tới thẻ.
///
/// Đây là toàn bộ những gì tầng OpenPGP cần từ mỗi nền tảng. Mọi logic giao
/// thức (SELECT, VERIFY, chaining, GET RESPONSE, RSA/ECC) nằm ở Dart, viết
/// một lần — thay vì bốn bản Kotlin/Swift/C++ dần lệch nhau như trước.
///
/// Có thể tự cài để nối với đầu đọc khác, hoặc để kiểm thử với thẻ giả lập.
abstract class ApduTransport {
  /// Gửi một APDU, trả về `data ‖ SW1 ‖ SW2` đúng như thẻ trả.
  ///
  /// Không tự xử lý `61xx`/`6Cxx`: việc đó thuộc tầng trên.
  Future<Uint8List> transmit(Uint8List apdu);

  /// Đóng kết nối. Gọi nhiều lần phải an toàn.
  ///
  /// [message] là câu hiện cho người dùng khi kết thúc (iOS NFC sheet).
  Future<void> close({String? message});

  /// Mô tả ngắn để ghi log/hiển thị (`PC/SC: tên đầu đọc`, `NFC`, `USB`).
  String get description;

  /// Kênh vật lý có giới hạn thời gian không (NFC trên iOS ~60 giây).
  bool get isContactless => false;
}

/// Phản hồi APDU đã tách SW.
class ApduResponse {
  final Uint8List data;
  final int sw;

  const ApduResponse(this.data, this.sw);

  factory ApduResponse.parse(Uint8List raw) {
    if (raw.length < 2) {
      throw const PgpCardException(CardStatus.communicationError,
          'Phản hồi của thẻ ngắn hơn 2 byte');
    }
    return ApduResponse(
      Uint8List.sublistView(raw, 0, raw.length - 2),
      (raw[raw.length - 2] << 8) | raw[raw.length - 1],
    );
  }

  int get sw1 => sw >> 8;
  int get sw2 => sw & 0xFF;
  bool get isOk => sw == 0x9000;

  @override
  String toString() => 'ApduResponse(${data.length}B, SW=${swHex(sw)})';
}

String swHex(int sw) => sw.toRadixString(16).padLeft(4, '0').toUpperCase();

/// Lỗi của tầng thẻ.
///
/// Dùng chung [CardStatus] với API cũ để ứng dụng xử lý lỗi một kiểu.
/// Vì sao thao tác bằng vân tay thất bại (applet BMC có vân tay, xem
/// [OpenPgpCard.bmcFingerprintAid]).
enum FingerprintFailure {
  /// Vân tay không khớp ngón đã đăng ký (hoặc hết giờ chờ chạm). Còn
  /// [PgpCardException.retriesLeft] lần.
  noMatch,

  /// Sai quá số lần cho phép. Nhập PIN (chế độ "PIN hoặc vân tay") hoặc nhờ
  /// quản trị mở khoá.
  blocked,

  /// Thẻ chưa có ngón nào: gọi [OpenPgpCard.enrollFingerprint] (cần PIN).
  notEnrolled,

  /// Thẻ và vi điều khiển của S-USB chưa ghép cặp khoá vân tay, hoặc ghép sai
  /// khoá: thẻ không tin kết quả cảm biến.
  notPaired,

  /// Cảm biến báo lỗi (không thấy ngón, ảnh kém, hết giờ) trong lúc đăng ký.
  sensorError,

  /// Đầu đọc không có cảm biến hoặc firmware chưa hỗ trợ (thẻ cầm tay qua
  /// NFC, S-USB chạy firmware cũ).
  noSensor,
}

/// Bước của phiên đăng ký vân tay, xem [FingerprintEnrollStop].
enum FingerprintEnrollStage {
  /// Chờ chạm để lấy mẫu [FingerprintEnrollStop.sample].
  captureSample,

  /// Xử lý ảnh của mẫu [FingerprintEnrollStop.sample].
  convertSample,

  /// Ghép các mẫu thành một ngón.
  mergeSamples,

  /// Lưu ngón vào cảm biến.
  storeTemplate,

  /// Lần chạm cuối, so với ngón vừa lấy mẫu.
  confirm,

  /// Firmware báo bước mà thư viện chưa biết, xem
  /// [FingerprintEnrollStop.rawStep].
  unknown,
}

/// Phiên đăng ký vân tay dừng ở đâu ([PgpCardException.enrollStop]).
class FingerprintEnrollStop {
  final FingerprintEnrollStage stage;

  /// Mẫu bị lỗi (từ 1) ở [FingerprintEnrollStage.captureSample] và
  /// [FingerprintEnrollStage.convertSample]; `null` với các bước khác.
  final int? sample;

  /// Mã lỗi cảm biến do firmware gửi kèm, đúng như nhận được; `null` khi
  /// firmware không gửi (applet OpenPGP vân tay, firmware ML-DSA cũ).
  final int? sensorCode;

  /// Byte bước gốc của firmware, `null` khi thư viện tự suy ra bước.
  final int? rawStep;

  /// Firmware báo máy chủ (host) đã huỷ lệnh.
  final bool hostCancelled;

  const FingerprintEnrollStop(this.stage,
      {this.sample, this.sensorCode, this.rawStep, this.hostCancelled = false});

  /// 3 byte `[bước, mã lỗi cảm biến, bị huỷ]` firmware ML-DSA gửi kèm lỗi
  /// đăng ký; `null` nếu [data] không phải dạng này.
  static FingerprintEnrollStop? parse(Uint8List data) {
    if (data.length != 3) return null;
    final step = data[0];
    final stage = switch (step >> 4) {
      2 => FingerprintEnrollStage.captureSample,
      3 => FingerprintEnrollStage.convertSample,
      4 => FingerprintEnrollStage.mergeSamples,
      5 => FingerprintEnrollStage.storeTemplate,
      6 => FingerprintEnrollStage.confirm,
      _ => FingerprintEnrollStage.unknown,
    };
    return FingerprintEnrollStop(stage,
        sample: switch (stage) {
          FingerprintEnrollStage.captureSample ||
          FingerprintEnrollStage.convertSample =>
            step & 0x0F,
          _ => null,
        },
        sensorCode: data[1],
        rawStep: step,
        hostCancelled: data[2] != 0);
  }

  @override
  String toString() => 'FingerprintEnrollStop(${stage.name}'
      '${sample == null ? '' : ', sample=$sample'}'
      '${sensorCode == null ? '' : ', sensor=0x${sensorCode!.toRadixString(16).padLeft(2, '0')}'}'
      '${hostCancelled ? ', hostCancelled' : ''})';
}

class PgpCardException implements Exception {
  final CardStatus status;
  final String message;

  /// Khác `null` khi lỗi đến từ bước xác thực/đăng ký vân tay.
  final FingerprintFailure? fingerprint;

  /// Status word gốc của thẻ, nếu lỗi đến từ thẻ.
  final int? sw;

  /// Số lần thử PIN còn lại, khi lỗi là sai PIN.
  final int? retriesLeft;

  /// Đăng ký vân tay dừng ở bước nào; `null` khi không biết bước hoặc lỗi
  /// không đến từ việc đăng ký.
  final FingerprintEnrollStop? enrollStop;

  const PgpCardException(this.status, this.message,
      {this.sw, this.retriesLeft, this.fingerprint, this.enrollStop});

  /// Ánh xạ SW của thẻ OpenPGP sang lỗi có nghĩa.
  factory PgpCardException.fromSw(int sw, String operation) {
    final hex = swHex(sw);
    if ((sw & 0xFFF0) == 0x63C0) {
      final left = sw & 0x0F;
      return PgpCardException(CardStatus.authError,
          '$operation: sai PIN, còn $left lần thử',
          sw: sw, retriesLeft: left);
    }
    return switch (sw) {
      0x6983 => PgpCardException(CardStatus.authError,
          '$operation: PIN đã bị khoá', sw: sw, retriesLeft: 0),
      0x6982 => PgpCardException(CardStatus.authError,
          '$operation: chưa xác thực PIN (hoặc PIN chỉ dùng được cho một chữ ký)',
          sw: sw),
      0x6985 => PgpCardException(CardStatus.operationNotSupported,
          '$operation: điều kiện sử dụng không thoả (khoá chưa có, '
          'hoặc thuật toán của khe không khớp thao tác)',
          sw: sw),
      0x6A88 => PgpCardException(CardStatus.operationNotSupported,
          '$operation: khe khoá trống', sw: sw),
      0x6A82 => PgpCardException(CardStatus.appletNotSelected,
          '$operation: không tìm thấy applet OpenPGP', sw: sw),
      0x6A80 || 0x6700 || 0x6A86 || 0x6B00 => PgpCardException(
          CardStatus.invalidParameters, '$operation: dữ liệu/tham số sai (SW=$hex)',
          sw: sw),
      0x6D00 || 0x6E00 => PgpCardException(CardStatus.operationNotSupported,
          '$operation: thẻ không hỗ trợ lệnh (SW=$hex)', sw: sw),
      0x6285 => PgpCardException(CardStatus.unsupportedCard,
          '$operation: applet đã bị khoá vĩnh viễn (TERMINATED)', sw: sw),
      _ => PgpCardException(
          CardStatus.unknownError, '$operation thất bại (SW=$hex)', sw: sw),
    };
  }

  @override
  String toString() {
    final s = sw == null ? '' : ', SW=${swHex(sw!)}';
    final f = fingerprint == null ? '' : ', ${fingerprint!.name}';
    return 'PgpCardException(${status.name}$s$f): $message';
  }
}

/// Dựng APDU dạng ngắn.
class Apdu {
  Apdu._();

  /// Case 1–4, độ dài ngắn. [le] = `null` → không có Le; `0` → Le=00 (256).
  static Uint8List build(int cla, int ins, int p1, int p2,
      {List<int>? data, int? le}) {
    if (data != null && data.length > 255) {
      throw ArgumentError('Dữ liệu APDU ngắn tối đa 255 byte; dùng chaining');
    }
    return Bytes.concat([
      [cla, ins, p1, p2],
      if (data != null && data.isNotEmpty) [data.length, ...data],
      if (le != null) [le & 0xFF],
    ]);
  }
}
