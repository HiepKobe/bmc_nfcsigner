import 'dart:typed_data';

/// Cách mở khoá trên applet BMC có vân tay (DO 0110, quản trị đặt). Một chế
/// độ chung cho cả 3 khoá: ký, giải mã và xác thực.
enum FingerprintMode {
  /// Chỉ PIN, như thẻ OpenPGP thường.
  pinOnly,

  /// PIN **hoặc** vân tay (mặc định). Nhập đúng PIN cũng mở khoá vân tay đã
  /// bị khoá.
  pinOrFinger,

  /// Chỉ vân tay: PIN không mở được khoá (vẫn cần PIN để đăng ký ngón).
  fingerOnly;

  static FingerprintMode fromByte(int b) => switch (b) {
        0 => FingerprintMode.pinOnly,
        2 => FingerprintMode.fingerOnly,
        _ => FingerprintMode.pinOrFinger,
      };

  int get byte => switch (this) {
        FingerprintMode.pinOnly => 0,
        FingerprintMode.pinOrFinger => 1,
        FingerprintMode.fingerOnly => 2,
      };
}

/// Trạng thái vân tay của applet (DO 0111, đọc không cần PIN).
class FingerprintStatus {
  /// Chế độ mở khoá, áp dụng cho cả ký, giải mã và xác thực (tên giữ từ bản
  /// đầu, khi vân tay chỉ dùng để ký). Xem thêm [mode].
  final FingerprintMode signMode;
  final int maxTries;
  final int triesLeft;

  /// Các khe (0..[slotCount]-1) đã có ngón được xác nhận.
  final List<int> enrolledSlots;

  /// Applet đã ghép cặp khoá với vi điều khiển của S-USB.
  final bool paired;
  final int slotCount;

  const FingerprintStatus({
    required this.signMode,
    required this.maxTries,
    required this.triesLeft,
    required this.enrolledSlots,
    required this.paired,
    required this.slotCount,
  });

  /// `[ver][mode][mode][maxTries][triesLeft][mask][paired][slots]` (applet hiện
  /// tại: 1 khe, như FIDO2)
  factory FingerprintStatus.parse(Uint8List d) {
    if (d.length < 8) throw const FormatException('DO 0111 quá ngắn');
    final slots = d[7];
    return FingerprintStatus(
      signMode: FingerprintMode.fromByte(d[1]),
      maxTries: d[3],
      triesLeft: d[4],
      enrolledSlots: [
        for (var i = 0; i < slots && i < 8; i++)
          if (d[5] & (1 << i) != 0) i
      ],
      paired: d[6] != 0,
      slotCount: slots,
    );
  }

  /// Chế độ chung cho cả 3 khoá (cùng giá trị với [signMode]).
  FingerprintMode get mode => signMode;

  bool get isEnrolled => enrolledSlots.isNotEmpty;
  bool get isBlocked => triesLeft == 0;

  /// Ký được bằng vân tay ngay bây giờ, không cần PIN.
  bool get canSignWithFinger =>
      signMode != FingerprintMode.pinOnly && paired && isEnrolled && !isBlocked;

  /// Dùng được vân tay ngay bây giờ cho ký, giải mã và xác thực.
  bool get canUseFinger => canSignWithFinger;

  /// Khe trống đầu tiên, hoặc `null` nếu đã đầy.
  int? get firstFreeSlot {
    for (var i = 0; i < slotCount; i++) {
      if (!enrolledSlots.contains(i)) return i;
    }
    return null;
  }

  FingerprintStatus copyWith({int? triesLeft}) => FingerprintStatus(
        signMode: signMode,
        maxTries: maxTries,
        triesLeft: triesLeft ?? this.triesLeft,
        enrolledSlots: enrolledSlots,
        paired: paired,
        slotCount: slotCount,
      );

  @override
  String toString() => 'FingerprintStatus(${signMode.name}, '
      'tries=$triesLeft/$maxTries, slots=$enrolledSlots/$slotCount, '
      'paired=$paired)';
}

/// Bước mà người dùng cần làm với cảm biến. Thư viện gọi
/// [FingerprintPrompt] **trước** mỗi lệnh phải chờ ngón tay: lệnh đó chặn vài
/// giây cho tới khi người dùng chạm.
enum FingerprintStep {
  /// Chạm để ký.
  touchToSign,

  /// Chạm để giải mã (khoá DEC).
  touchToDecrypt,

  /// Chạm để xác thực (khoá AUT, INTERNAL AUTHENTICATE).
  touchToAuthenticate,

  /// Chạm cho mẫu thứ [FingerprintPrompt.sample] khi đăng ký.
  touchSample,

  /// Lần chạm trước không dùng được; chạm lại cùng mẫu.
  retrySample,

  /// Đủ mẫu: chạm thêm một lần để xác nhận ngón vừa đăng ký.
  touchToConfirm,
}

class FingerprintPrompt {
  final FingerprintStep step;

  /// Mẫu hiện tại (1..[samples]) khi đăng ký; 0 với các bước khác.
  final int sample;
  final int samples;

  const FingerprintPrompt(this.step, {this.sample = 0, this.samples = 0});

  /// Câu gợi ý sẵn (tiếng Việt) cho giao diện.
  String get message => switch (step) {
        FingerprintStep.touchToSign => 'Chạm ngón tay lên cảm biến để ký',
        FingerprintStep.touchToDecrypt => 'Chạm ngón tay lên cảm biến để giải mã',
        FingerprintStep.touchToAuthenticate =>
          'Chạm ngón tay lên cảm biến để xác thực',
        FingerprintStep.touchSample => sample <= 1
            ? 'Đặt ngón tay lên cảm biến (mẫu 1/$samples)'
            : 'Nhấc ngón lên rồi đặt lại (mẫu $sample/$samples)',
        FingerprintStep.retrySample =>
          'Chưa đọc được vân tay, đặt lại ngón (mẫu $sample/$samples)',
        FingerprintStep.touchToConfirm =>
          'Chạm thêm một lần để xác nhận ngón vừa đăng ký',
      };

  @override
  String toString() => 'FingerprintPrompt(${step.name}, $sample/$samples)';
}

/// Nhận lời nhắc chạm cảm biến.
typedef FingerprintPromptCallback = void Function(FingerprintPrompt prompt);
