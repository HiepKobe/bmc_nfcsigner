import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

/// Tiện ích byte dùng chung cho tầng OpenPGP.
///
/// Để nội bộ: người dùng thư viện không cần những hàm này, và giữ chúng ngoài
/// API công khai thì sau này đổi được mà không phá ai.
class Bytes {
  Bytes._();

  static Uint8List concat(List<List<int>> parts) {
    final out = BytesBuilder(copy: false);
    for (final p in parts) {
      out.add(p);
    }
    return out.toBytes();
  }

  static Uint8List u16(int v) {
    if (v < 0 || v > 0xFFFF) {
      throw ArgumentError('Giá trị $v không vừa 2 byte');
    }
    return Uint8List.fromList([(v >> 8) & 0xFF, v & 0xFF]);
  }

  static int readU16(Uint8List b, int off) => (b[off] << 8) | b[off + 1];

  /// Số nguyên không dấu, big-endian, đúng [length] byte (đệm 0 bên trái).
  ///
  /// Độ dài cố định là bắt buộc với toạ độ EC và bí mật ECDH: bỏ byte 0 đầu
  /// thì hai bên băm ra hai giá trị khác nhau, cứ khoảng 1/256 lần thì hỏng.
  static Uint8List bigIntToBytes(BigInt v, int length) {
    if (v.isNegative) throw ArgumentError('Số âm');
    final out = Uint8List(length);
    var x = v;
    for (var i = length - 1; i >= 0; i--) {
      out[i] = (x & BigInt.from(0xFF)).toInt();
      x = x >> 8;
    }
    if (x != BigInt.zero) {
      throw ArgumentError('Số không vừa $length byte');
    }
    return out;
  }

  /// Số nguyên không dấu, big-endian, độ dài tối thiểu.
  static Uint8List bigIntToMinimalBytes(BigInt v) {
    if (v == BigInt.zero) return Uint8List(1);
    return bigIntToBytes(v, (v.bitLength + 7) >> 3);
  }

  static BigInt bytesToBigInt(List<int> b) {
    var r = BigInt.zero;
    for (final x in b) {
      r = (r << 8) | BigInt.from(x & 0xFF);
    }
    return r;
  }

  static String hex(List<int> b) =>
      b.map((x) => (x & 0xFF).toRadixString(16).padLeft(2, '0')).join();

  static Uint8List fromHex(String s) {
    final clean = s.replaceAll(RegExp(r'[\s:]'), '');
    if (clean.length.isOdd) throw FormatException('Chuỗi hex lẻ: $s');
    final out = Uint8List(clean.length ~/ 2);
    for (var i = 0; i < out.length; i++) {
      out[i] = int.parse(clean.substring(i * 2, i * 2 + 2), radix: 16);
    }
    return out;
  }

  /// So sánh hằng thời gian.
  static bool constantTimeEquals(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }

  /// Ghi đè bằng 0. Dart không hứa xoá hết bản sao trong bộ nhớ, nhưng bỏ
  /// được bản dễ đọc nhất mà không tốn gì.
  static void wipe(Uint8List? b) {
    if (b == null) return;
    b.fillRange(0, b.length, 0);
  }

  static final Random _osRandom = Random.secure();

  /// Byte ngẫu nhiên từ CSPRNG của hệ điều hành.
  static Uint8List random(int n) {
    final out = Uint8List(n);
    for (var i = 0; i < n; i++) {
      out[i] = _osRandom.nextInt(256);
    }
    return out;
  }

  /// SecureRandom cho pointycastle, gieo từ CSPRNG của hệ điều hành.
  static SecureRandom secureRandom() {
    final r = FortunaRandom();
    r.seed(KeyParameter(random(32)));
    return r;
  }
}
