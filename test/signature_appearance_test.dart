import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:flutter/painting.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:nfcsigner/models/pdf_signature_config.dart';
import 'package:nfcsigner/src/pdf/pdf_incremental_signer.dart';
import 'package:nfcsigner/src/pdf/signature_appearance.dart';

/// PNG [w]x[h] trong suốt, nét ký (màu đỏ) chỉ ở vùng [ink].
Future<Uint8List> _paddedSignature(int w, int h, Rect ink) async {
  final rec = ui.PictureRecorder();
  Canvas(rec).drawRect(ink, Paint()..color = const Color(0xFFFF0000));
  final img = await rec.endRecording().toImage(w, h);
  final png = await img.toByteData(format: ui.ImageByteFormat.png);
  return png!.buffer.asUint8List();
}

/// Khung bao (theo điểm ảnh) của các điểm thoả [test], bỏ 3px viền khung.
Rect _bounds(PdfAppearanceImage a, bool Function(int r, int g, int b) test) {
  var minX = a.width, minY = a.height, maxX = -1, maxY = -1;
  for (var y = 3; y < a.height - 3; y++) {
    for (var x = 3; x < a.width - 3; x++) {
      final i = y * a.width + x;
      if (a.alpha[i] < 128) continue;
      if (!test(a.rgb[i * 3], a.rgb[i * 3 + 1], a.rgb[i * 3 + 2])) continue;
      if (x < minX) minX = x;
      if (x > maxX) maxX = x;
      if (y < minY) minY = y;
      if (y > maxY) maxY = y;
    }
  }
  return Rect.fromLTRB(minX.toDouble(), minY.toDouble(), maxX + 1.0, maxY + 1.0);
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('nét ký sát lề trái, cùng trục giữa với khối chữ', () async {
    // Ảnh 400x200 nhưng nét ký chỉ ở góc dưới bên phải.
    final sig = await _paddedSignature(400, 200, const Rect.fromLTRB(240, 120, 380, 180));
    const scale = 3.0;
    final a = await SignatureAppearanceRenderer.render(
      width: 200,
      height: 100,
      scale: scale,
      signatureImage: sig,
      imageWidth: 72,
      imageHeight: 72,
      lines: ['Ký bởi: Nguyễn Văn A', 'Ngày ký: 09/12/2026 10:00:00'],
    );

    final image = _bounds(a, (r, g, b) => r > 200 && g < 80 && b < 80);
    final text = _bounds(a, (r, g, b) => b > 100 && r < 80);

    expect(image.isEmpty, isFalse);
    expect(text.isEmpty, isFalse);
    // Nét ký bắt đầu ở lề trái (4 pt), không trôi sang phải theo viền trong suốt.
    expect(image.left / scale, closeTo(4, 1));
    // Nét ký lấp đầy ô ảnh theo chiều ngang (tỉ lệ nét 140:60 -> 72 x ~31).
    expect(image.width / scale, closeTo(72, 1.5));
    // Chữ nằm ngay sau ảnh, không chồng lên ảnh.
    expect(text.left, greaterThan(image.right));
    expect((text.left - image.right) / scale, lessThan(10));
    // Ảnh và khối chữ cùng trục giữa theo chiều dọc với khung.
    expect(image.center.dy / scale, closeTo(50, 1));
    expect(text.center.dy / scale, closeTo(50, 3));
  });

  test('ảnh nền trắng (JPEG) cũng được cắt viền', () async {
    final rec = ui.PictureRecorder();
    Canvas(rec)
      ..drawRect(const Rect.fromLTWH(0, 0, 300, 300), Paint()..color = const Color(0xFFFFFFFF))
      ..drawRect(const Rect.fromLTRB(150, 100, 290, 160), Paint()..color = const Color(0xFFFF0000));
    final png = await (await rec.endRecording().toImage(300, 300))
        .toByteData(format: ui.ImageByteFormat.png);
    final a = await SignatureAppearanceRenderer.render(
      width: 200,
      height: 100,
      scale: 3,
      signatureImage: png!.buffer.asUint8List(),
      imageWidth: 72,
      imageHeight: 72,
      lines: const ['Ký bởi: A'],
    );
    final image = _bounds(a, (r, g, b) => r > 200 && g < 80 && b < 80);
    expect(image.left / 3, closeTo(4, 1));
    expect(image.center.dy / 3, closeTo(50, 1));
  });

  test('mẫu "Chỉ hình ảnh": ảnh lấp vừa khung, giữa khung, không chữ, không viền', () async {
    final sig = await _paddedSignature(400, 200, const Rect.fromLTRB(240, 120, 380, 180));
    const scale = 3.0;
    final a = await SignatureAppearanceRenderer.render(
      width: 200,
      height: 100,
      scale: scale,
      signatureImage: sig,
      imageWidth: 192,
      imageHeight: 94,
      imageOnly: true,
      lines: const ['Ngày ký: 09/12/2026 10:00:00'],
    );
    final image = _bounds(a, (r, g, b) => r > 200 && g < 80 && b < 80);
    // Nét 140:60 vừa ô 192 x 94 theo chiều ngang (trừ 1px chừa quanh nét), giữa khung.
    expect(image.width / scale, closeTo(192, 4));
    expect(image.center.dx / scale, closeTo(100, 1));
    expect(image.center.dy / scale, closeTo(50, 1));
    // Không có điểm nào ngoài nét ký (không chữ, không viền khung).
    var others = 0;
    for (var i = 0; i < a.width * a.height; i++) {
      if (a.alpha[i] < 128) continue;
      final r = a.rgb[i * 3], g = a.rgb[i * 3 + 1], b = a.rgb[i * 3 + 2];
      if (!(r > 200 && g < 80 && b < 80)) others++;
    }
    expect(others, 0);
  });

  test('isImageOnly: cờ imageOnly, hoặc tên người ký rỗng kèm ảnh', () {
    final img = Uint8List.fromList([1]);
    expect(PdfSignatureConfig(signatureImage: img, imageOnly: true).isImageOnly, isTrue);
    expect(PdfSignatureConfig(signatureImage: img, signerName: '').isImageOnly, isTrue);
    expect(PdfSignatureConfig(signatureImage: img).isImageOnly, isFalse);
    expect(PdfSignatureConfig(signatureImage: img, signerName: 'A').isImageOnly, isFalse);
    // Không có ảnh thì vẫn vẽ chữ như thường.
    expect(const PdfSignatureConfig(imageOnly: true, signerName: '').isImageOnly, isFalse);
  });

  test('mẫu "Chỉ thông tin": khối chữ căn giữa theo chiều dọc', () async {
    for (final lines in [
      ['Ký bởi: A'],
      ['Ký bởi: Nguyễn Văn A', 'Ngày ký: 09/12/2026 10:00:00', 'Nơi ký: Hà Nội'],
    ]) {
      final a = await SignatureAppearanceRenderer.render(
          width: 200, height: 100, scale: 3, lines: lines);
      final text = _bounds(a, (r, g, b) => b > 100 && r < 80);
      expect(text.isEmpty, isFalse);
      expect(text.center.dy / 3, closeTo(50, 3), reason: '${lines.length} dòng');
      expect(text.left / 3, closeTo(4, 2));
    }
  });

  test('trimToInk: chỉ còn phần có nét (gửi xuống Android / Windows)', () async {
    final sig = await _paddedSignature(400, 200, const Rect.fromLTRB(240, 120, 380, 180));
    final trimmed = await SignatureAppearanceRenderer.trimToInk(sig);
    final img = (await (await ui.instantiateImageCodec(trimmed)).getNextFrame()).image;
    // Nét 140 x 60, chừa 1px mỗi bên.
    expect(img.width, inInclusiveRange(140, 143));
    expect(img.height, inInclusiveRange(60, 63));
    // Ảnh không có viền thừa / không đọc được: trả nguyên.
    final bad = Uint8List.fromList([1, 2, 3]);
    expect(identical(await SignatureAppearanceRenderer.trimToInk(bad), bad), isTrue);
  });
}
