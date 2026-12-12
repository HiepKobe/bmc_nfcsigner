import 'dart:typed_data';

import 'bytes.dart';

/// Một phần tử BER-TLV.
///
/// Thẻ OpenPGP trả dữ liệu ở dạng BER-TLV với tag nhiều byte (`7F49`, `5F52`)
/// và độ dài dạng ngắn/dài. Tag được giữ nguyên dạng số nhiều byte (ví dụ
/// `0x7F49`) để so với hằng số trong đặc tả cho dễ đọc.
class Tlv {
  final int tag;
  final Uint8List value;

  const Tlv(this.tag, this.value);

  /// Bit 6 của byte tag đầu: phần tử chứa các phần tử con.
  bool get isConstructed {
    var first = tag;
    while (first > 0xFF) {
      first >>= 8;
    }
    return (first & 0x20) != 0;
  }

  List<Tlv> get children => isConstructed ? Tlv.parseAll(value) : const [];

  /// Tìm theo chiều sâu phần tử đầu tiên có [wanted], kể cả chính nó.
  Tlv? find(int wanted) {
    if (tag == wanted) return this;
    for (final c in children) {
      final hit = c.find(wanted);
      if (hit != null) return hit;
    }
    return null;
  }

  static Tlv? findIn(List<Tlv> list, int wanted) {
    for (final t in list) {
      final hit = t.find(wanted);
      if (hit != null) return hit;
    }
    return null;
  }

  /// Phân tích một chuỗi TLV liên tiếp.
  ///
  /// Dữ liệu dị dạng ném [FormatException] thay vì trả kết quả cắt cụt: một
  /// khoá công khai đọc thiếu byte mà vẫn "thành công" là thứ nguy hiểm nhất.
  static List<Tlv> parseAll(Uint8List data) {
    final out = <Tlv>[];
    var off = 0;
    while (off < data.length) {
      // Byte đệm 00/FF giữa các phần tử được ISO 7816-4 cho phép.
      if (data[off] == 0x00 || data[off] == 0xFF) {
        off++;
        continue;
      }
      var tag = data[off++];
      if ((tag & 0x1F) == 0x1F) {
        do {
          if (off >= data.length) throw const FormatException('Tag TLV cụt');
          tag = (tag << 8) | data[off];
        } while ((data[off++] & 0x80) != 0);
      }
      if (off >= data.length) throw const FormatException('Thiếu độ dài TLV');
      var len = data[off++];
      if (len == 0x80) throw const FormatException('Độ dài TLV vô hạn');
      if (len > 0x80) {
        final n = len & 0x7F;
        if (n > 3 || off + n > data.length) {
          throw const FormatException('Độ dài TLV không hợp lệ');
        }
        len = 0;
        for (var i = 0; i < n; i++) {
          len = (len << 8) | data[off++];
        }
      }
      if (off + len > data.length) {
        throw FormatException('Giá trị TLV vượt quá dữ liệu (tag '
            '${tag.toRadixString(16)}, cần $len, còn ${data.length - off})');
      }
      out.add(Tlv(tag, Uint8List.sublistView(data, off, off + len)));
      off += len;
    }
    return out;
  }

  /// Mã hoá độ dài BER.
  static Uint8List encodeLength(int len) {
    if (len < 0x80) return Uint8List.fromList([len]);
    if (len <= 0xFF) return Uint8List.fromList([0x81, len]);
    if (len <= 0xFFFF) return Uint8List.fromList([0x82, len >> 8, len & 0xFF]);
    throw ArgumentError('Độ dài TLV quá lớn: $len');
  }

  /// Mã hoá một phần tử. [tag] có thể là 1 hoặc 2 byte.
  static Uint8List encode(int tag, List<int> value) {
    final tagBytes = tag > 0xFF
        ? [(tag >> 8) & 0xFF, tag & 0xFF]
        : [tag & 0xFF];
    return Bytes.concat([tagBytes, encodeLength(value.length), value]);
  }
}

/// Bộ dựng DER tối thiểu cho SubjectPublicKeyInfo.
///
/// Chỉ đủ dùng cho khoá công khai RSA và EC; không phải thư viện ASN.1.
class Der {
  Der._();

  static Uint8List sequence(List<List<int>> items) =>
      Tlv.encode(0x30, Bytes.concat(items));

  static Uint8List integer(BigInt v) {
    var b = Bytes.bigIntToMinimalBytes(v);
    // INTEGER là số có dấu: bit cao bật thì phải thêm 00 để nó vẫn dương.
    if (b[0] & 0x80 != 0) b = Bytes.concat([[0], b]);
    return Tlv.encode(0x02, b);
  }

  static Uint8List oid(List<int> encoded) => Tlv.encode(0x06, encoded);

  static Uint8List nullValue() => Uint8List.fromList([0x05, 0x00]);

  static Uint8List bitString(List<int> bytes) =>
      Tlv.encode(0x03, Bytes.concat([[0], bytes]));

  static Uint8List octetString(List<int> bytes) => Tlv.encode(0x04, bytes);
}
