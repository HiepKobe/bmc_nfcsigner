import 'dart:typed_data';

import '../openpgp/bytes.dart';

/// Mã hoá một phần tử DER (độ dài tới 16 MB).
Uint8List derEncode(int tag, List<int> content) {
  final n = content.length;
  final List<int> len;
  if (n < 0x80) {
    len = [n];
  } else if (n <= 0xFF) {
    len = [0x81, n];
  } else if (n <= 0xFFFF) {
    len = [0x82, n >> 8, n & 0xFF];
  } else {
    len = [0x83, n >> 16, (n >> 8) & 0xFF, n & 0xFF];
  }
  return Bytes.concat([
    [tag],
    len,
    content
  ]);
}

Uint8List derSequence(List<List<int>> items) =>
    derEncode(0x30, Bytes.concat(items));
Uint8List derOid(List<int> body) => derEncode(0x06, body);
Uint8List derOctets(List<int> b) => derEncode(0x04, b);

/// SET OF theo DER: các phần tử xếp tăng dần theo mã hoá.
Uint8List derSetOf(List<Uint8List> items, {int tag = 0x31}) {
  final sorted = [...items]..sort((a, b) {
      for (var i = 0; i < a.length && i < b.length; i++) {
        if (a[i] != b[i]) return a[i] - b[i];
      }
      return a.length - b.length;
    });
  return derEncode(tag, Bytes.concat(sorted));
}

bool bytesEqual(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

/// Một phần tử DER kèm vị trí trong dữ liệu gốc, để lấy lại đúng các byte đã
/// được ký (TBSCertificate, signedAttrs…).
class DerNode {
  final Uint8List src;
  final int start, bodyStart, end;
  DerNode(this.src, this.start, this.bodyStart, this.end);

  int get tag => src[start];
  Uint8List get raw => Uint8List.sublistView(src, start, end);
  Uint8List get body => Uint8List.sublistView(src, bodyStart, end);

  List<DerNode> get children {
    final out = <DerNode>[];
    var p = bodyStart;
    while (p < end) {
      final n = DerNode.at(src, p, end);
      out.add(n);
      p = n.end;
    }
    return out;
  }

  static DerNode at(Uint8List d, int p, [int? limit]) {
    final lim = limit ?? d.length;
    if (p + 2 > lim) throw const FormatException('DER bị cắt cụt');
    if (d[p] & 0x1F == 0x1F) throw const FormatException('Tag DER nhiều byte');
    var len = d[p + 1];
    var q = p + 2;
    if (len & 0x80 != 0) {
      final n = len & 0x7F;
      if (n == 0 || n > 4 || q + n > lim) {
        throw const FormatException('Độ dài DER không hợp lệ');
      }
      len = 0;
      for (var i = 0; i < n; i++) {
        len = (len << 8) | d[q++];
      }
    }
    if (q + len > lim) throw const FormatException('DER vượt quá dữ liệu');
    return DerNode(d, p, q, q + len);
  }
}
