/// Tình trạng PIN của USB token, theo cờ PKCS#11 do driver báo.
///
/// Chuẩn PKCS#11 không cho biết số lần thử còn lại chính xác: chỉ có các mức
/// dưới đây. Một số driver không cập nhật các cờ này.
enum Pkcs11PinStatus {
  /// Không có dấu hiệu nhập sai.
  ok,

  /// Đã nhập sai ít nhất một lần.
  countLow,

  /// Chỉ còn một lần thử: nhập sai nữa sẽ khóa PIN.
  finalTry,

  /// PIN đã bị khóa.
  locked,
}

/// Thông tin USB token (CK_TOKEN_INFO).
class Pkcs11TokenInfo {
  const Pkcs11TokenInfo({
    required this.slotId,
    this.label = '',
    this.serial = '',
    this.manufacturer = '',
    this.model = '',
    this.loginRequired = true,
    this.protectedAuthPath = false,
    this.pinCountLow = false,
    this.pinFinalTry = false,
    this.pinLocked = false,
    this.pinToBeChanged = false,
    this.minPinLength = 0,
    this.maxPinLength = 0,
  });

  factory Pkcs11TokenInfo.fromMap(Map<dynamic, dynamic> m) => Pkcs11TokenInfo(
        slotId: m['slotId'] as int,
        label: m['tokenLabel'] as String? ?? '',
        serial: m['tokenSerial'] as String? ?? '',
        manufacturer: m['tokenManufacturer'] as String? ?? '',
        model: m['tokenModel'] as String? ?? '',
        loginRequired: m['loginRequired'] as bool? ?? true,
        protectedAuthPath: m['protectedAuthPath'] as bool? ?? false,
        pinCountLow: m['pinCountLow'] as bool? ?? false,
        pinFinalTry: m['pinFinalTry'] as bool? ?? false,
        pinLocked: m['pinLocked'] as bool? ?? false,
        pinToBeChanged: m['pinToBeChanged'] as bool? ?? false,
        minPinLength: m['minPinLength'] as int? ?? 0,
        maxPinLength: m['maxPinLength'] as int? ?? 0,
      );

  final int slotId;
  final String label;
  final String serial;
  final String manufacturer;
  final String model;

  /// Token yêu cầu đăng nhập (PIN) trước khi ký.
  final bool loginRequired;

  /// Token có bàn phím/hộp thoại nhập PIN riêng: có thể ký với PIN rỗng.
  final bool protectedAuthPath;
  final bool pinCountLow;
  final bool pinFinalTry;
  final bool pinLocked;

  /// PIN mặc định hoặc hết hạn, cần đổi (bằng phần mềm của nhà cung cấp).
  final bool pinToBeChanged;

  /// Độ dài PIN cho phép; 0 nếu driver không cho biết.
  final int minPinLength;
  final int maxPinLength;

  Pkcs11PinStatus get pinStatus => pinLocked
      ? Pkcs11PinStatus.locked
      : pinFinalTry
          ? Pkcs11PinStatus.finalTry
          : pinCountLow
              ? Pkcs11PinStatus.countLow
              : Pkcs11PinStatus.ok;

  @override
  String toString() => 'Pkcs11TokenInfo($label #$serial, slot $slotId, PIN: ${pinStatus.name})';
}
