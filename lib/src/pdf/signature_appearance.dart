import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:flutter/painting.dart';

import 'pdf_incremental_signer.dart';

/// Vẽ hình hiển thị của chữ ký (ảnh chữ ký bên trái, thông tin bên phải)
/// thành ảnh raster để nhúng vào PDF.
///
/// Vẽ bằng engine của Flutter nên dùng được font hệ thống — tiếng Việt có dấu
/// hiển thị đúng mà không phải nhúng font vào PDF.
class SignatureAppearanceRenderer {
  const SignatureAppearanceRenderer._();

  static Future<PdfAppearanceImage> render({
    required double width,
    required double height,
    required List<String> lines,
    Uint8List? signatureImage,
    double imageWidth = 50,
    double imageHeight = 50,
    double scale = 3,
    bool imageOnly = false,
  }) async {
    final hasImage = signatureImage != null && signatureImage.isNotEmpty;
    imageOnly = imageOnly && hasImage;
    if (width <= 0 || height <= 0) {
      throw ArgumentError('Kích thước khung chữ ký phải dương');
    }
    final pw = (width * scale).round();
    final ph = (height * scale).round();

    final recorder = ui.PictureRecorder();
    final canvas = Canvas(recorder)..scale(scale);
    const color = Color(0xFF1A3D8F);

    if (!imageOnly) {
      canvas.drawRect(
        Rect.fromLTWH(0.5, 0.5, width - 1, height - 1),
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 0.8
          ..color = color,
      );
    }

    const pad = 4.0;
    var textLeft = pad;
    if (hasImage) {
      final codec = await ui.instantiateImageCodec(signatureImage);
      final frame = await codec.getNextFrame();
      final img = frame.image;
      // Bỏ phần nền trong suốt / trắng quanh nét ký: nếu không, nét ký nằm
      // lệch trong ô ảnh và trông không thẳng hàng với chữ bên cạnh.
      final src = await _inkBounds(img);
      // Giữ tỉ lệ ảnh, vừa trong ô imageWidth x imageHeight và trong khung
      // (mẫu "Chỉ hình ảnh": được dùng cả khung, ngoài ra chỉ nửa trái).
      final boxW = imageWidth.clamp(1.0, imageOnly ? width - 2 * pad : width / 2);
      final boxH = imageHeight.clamp(1.0, height - 2 * pad);
      final ratio = (boxW / src.width) < (boxH / src.height)
          ? boxW / src.width
          : boxH / src.height;
      final dw = src.width * ratio;
      final dh = src.height * ratio;
      // Sát lề trái, căn giữa theo chiều dọc — cùng trục giữa với khối chữ;
      // mẫu "Chỉ hình ảnh": giữa khung.
      canvas.drawImageRect(
        img,
        src,
        Rect.fromLTWH(imageOnly ? (width - dw) / 2 : pad, (height - dh) / 2, dw, dh),
        Paint()..filterQuality = FilterQuality.high,
      );
      img.dispose();
      // Chữ bắt đầu ngay sau phần ảnh thật sự vẽ ra, không phải sau ô ảnh.
      textLeft = pad + dw + 6;
    }

    final textWidth = width - textLeft - pad;
    if (!imageOnly && lines.isNotEmpty && textWidth > 10) {
      // Thu nhỏ chữ cho tới khi vừa khung.
      for (var fontSize = 9.0; fontSize >= 4; fontSize -= 0.5) {
        final painter = TextPainter(
          text: TextSpan(
            children: [
              for (var i = 0; i < lines.length; i++)
                TextSpan(
                  text: i == lines.length - 1 ? lines[i] : '${lines[i]}\n',
                  style: TextStyle(
                    fontSize: fontSize,
                    height: 1.25,
                    // Chia đều khoảng cách dòng trên/dưới để khối chữ căn
                    // giữa đúng theo chiều dọc với mọi font (SF trên iOS,
                    // Roboto trên Android có ascent/descent khác nhau).
                    leadingDistribution: TextLeadingDistribution.even,
                    color: color,
                    fontWeight: i == 0 ? FontWeight.bold : FontWeight.normal,
                  ),
                ),
            ],
          ),
          textDirection: TextDirection.ltr,
        )..layout(maxWidth: textWidth);
        if (painter.height <= height - 2 * pad || fontSize <= 4) {
          painter.paint(
              canvas, Offset(textLeft, (height - painter.height) / 2));
          painter.dispose();
          break;
        }
        painter.dispose();
      }
    }

    final picture = recorder.endRecording();
    final image = await picture.toImage(pw, ph);
    picture.dispose();
    final data = await image.toByteData(format: ui.ImageByteFormat.rawStraightRgba);
    image.dispose();
    if (data == null) throw StateError('Không vẽ được hình chữ ký');

    final rgba = data.buffer.asUint8List(data.offsetInBytes, data.lengthInBytes);
    final rgb = Uint8List(pw * ph * 3);
    final alpha = Uint8List(pw * ph);
    // Đọc theo từng hàng: phòng khi engine trả hàng có byte đệm.
    final stride = rgba.length ~/ ph;
    if (stride < pw * 4) throw StateError('Không vẽ được hình chữ ký');
    for (var y = 0, i = 0; y < ph; y++) {
      for (var x = 0, j = y * stride; x < pw; x++, i++, j += 4) {
        rgb[i * 3] = rgba[j];
        rgb[i * 3 + 1] = rgba[j + 1];
        rgb[i * 3 + 2] = rgba[j + 2];
        alpha[i] = rgba[j + 3];
      }
    }
    return PdfAppearanceImage(width: pw, height: ph, rgb: rgb, alpha: alpha);
  }

  /// Ảnh chữ ký chỉ còn phần có nét (PNG), để lớp native (Android, Windows)
  /// căn ảnh theo nét ký thật như bộ vẽ Dart. Trả lại [bytes] nếu ảnh không
  /// có viền thừa hoặc không đọc được.
  static Future<Uint8List> trimToInk(Uint8List bytes) async {
    try {
      final codec = await ui.instantiateImageCodec(bytes);
      final img = (await codec.getNextFrame()).image;
      codec.dispose();
      try {
        final r = await _inkBounds(img);
        if (r.width >= img.width && r.height >= img.height) return bytes;
        final rec = ui.PictureRecorder();
        Canvas(rec).drawImageRect(
            img, r, Rect.fromLTWH(0, 0, r.width, r.height), Paint());
        final pic = rec.endRecording();
        final out = await pic.toImage(r.width.round(), r.height.round());
        pic.dispose();
        final png = await out.toByteData(format: ui.ImageByteFormat.png);
        out.dispose();
        return png == null ? bytes : png.buffer.asUint8List(png.offsetInBytes, png.lengthInBytes);
      } finally {
        img.dispose();
      }
    } catch (_) {
      return bytes;
    }
  }

  /// Vùng có nét (bỏ viền trong suốt hoặc trắng) của [img]; cả ảnh nếu ảnh
  /// trống hoặc không đọc được điểm ảnh.
  static Future<Rect> _inkBounds(ui.Image img) async {
    final full = Rect.fromLTWH(0, 0, img.width.toDouble(), img.height.toDouble());
    final data = await img.toByteData(format: ui.ImageByteFormat.rawRgba);
    if (data == null) return full;
    final w = img.width, h = img.height;
    final stride = data.lengthInBytes ~/ h; // phòng khi hàng có đệm
    if (stride < w * 4) return full;
    final px = data.buffer.asUint8List(data.offsetInBytes, data.lengthInBytes);
    var minX = w, minY = h, maxX = -1, maxY = -1;
    for (var y = 0; y < h; y++) {
      final row = y * stride;
      for (var x = 0; x < w; x++) {
        final i = row + x * 4;
        final a = px[i + 3];
        if (a <= 16) continue; // trong suốt
        // rawRgba là premultiplied: trắng có r = g = b = a.
        final t = a * 0.92;
        if (px[i] >= t && px[i + 1] >= t && px[i + 2] >= t) continue; // trắng
        if (x < minX) minX = x;
        if (x > maxX) maxX = x;
        if (y < minY) minY = y;
        if (y > maxY) maxY = y;
      }
    }
    if (maxX < 0) return full;
    return Rect.fromLTRB(
      (minX - 1).clamp(0, w).toDouble(),
      (minY - 1).clamp(0, h).toDouble(),
      (maxX + 2).clamp(0, w).toDouble(),
      (maxY + 2).clamp(0, h).toDouble(),
    );
  }
}
