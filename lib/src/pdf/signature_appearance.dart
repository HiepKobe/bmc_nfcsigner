import 'dart:ui' as ui;

import 'package:flutter/foundation.dart';
import 'package:flutter/painting.dart';

import '../../models/pdf_signature_config.dart';
import 'pdf_incremental_signer.dart';

/// Vẽ hình hiển thị của chữ ký thành ảnh raster để nhúng vào PDF — cùng kiểu
/// với ký HSM (hsmsigner) và ký thẻ trên Android / Windows:
///
/// - ảnh chữ ký bên trái (sát lề 5 pt), giữ tỉ lệ, chỉ phần có nét;
/// - bên phải: tên người ký (đậm 9 pt), "Ngày:", "Email:", "Location:" (7 pt),
///   chữ đen, mỗi dòng cách nhau 12 pt, quá dài thì cắt bằng "…";
/// - ảnh và khối chữ cùng căn giữa theo chiều dọc; không vẽ viền khung;
/// - mẫu "Chỉ hình ảnh" ([imageOnly]): chỉ ảnh, giữa khung.
///
/// Vẽ bằng engine của Flutter nên dùng được font hệ thống — tiếng Việt có dấu
/// hiển thị đúng mà không phải nhúng font vào PDF.
class SignatureAppearanceRenderer {
  const SignatureAppearanceRenderer._();

  /// Lề quanh ảnh và chữ (pt).
  static const padding = 5.0;

  /// Khoảng cách giữa hai dòng chữ (pt).
  static const lineStep = 12.0;

  /// Chỉ dùng cho test: font vẽ chữ (mặc định: font hệ thống).
  @visibleForTesting
  static String? debugFontFamily;

  /// Ngày ký dạng hiển thị: `dd/MM/yyyy HH:mm:ss`.
  static String formatDate(DateTime d) {
    String two(int v) => v.toString().padLeft(2, '0');
    return '${two(d.day)}/${two(d.month)}/${d.year} '
        '${two(d.hour)}:${two(d.minute)}:${two(d.second)}';
  }

  /// [render] theo cấu hình [config] của người gọi.
  static Future<PdfAppearanceImage> renderConfig(
    PdfSignatureConfig config, {
    required DateTime signDate,
    String? location,
  }) =>
      render(
        width: config.width,
        height: config.height,
        signatureImage: config.signatureImage,
        imageWidth: config.signatureImageWidth,
        imageHeight: config.signatureImageHeight,
        imageOnly: config.isImageOnly,
        signerName: config.signerName,
        signDate: signDate,
        contact: config.contact,
        location: location,
      );

  static Future<PdfAppearanceImage> render({
    required double width,
    required double height,
    String? signerName,
    DateTime? signDate,
    String? contact,
    String? location,
    Uint8List? signatureImage,
    double imageWidth = 50,
    double imageHeight = 50,
    double scale = 4,
    bool imageOnly = false,
  }) async {
    if (width <= 0 || height <= 0) {
      throw ArgumentError('Kích thước khung chữ ký phải dương');
    }
    final pw = (width * scale).round();
    final ph = (height * scale).round();

    final recorder = ui.PictureRecorder();
    final canvas = Canvas(recorder, Rect.fromLTWH(0, 0, pw.toDouble(), ph.toDouble()))
      ..scale(scale);

    var textLeft = padding;
    var drewImageOnly = false;
    if (signatureImage != null && signatureImage.isNotEmpty) {
      try {
        final codec = await ui.instantiateImageCodec(signatureImage);
        final img = (await codec.getNextFrame()).image;
        codec.dispose();
        // Bỏ phần nền trong suốt / trắng quanh nét ký: nếu không, nét ký nằm
        // lệch trong ô ảnh và trông không thẳng hàng với chữ bên cạnh.
        final src = await _inkBounds(img);
        double fitIn(double v, double max) => v.clamp(1.0, max < 1 ? 1.0 : max);
        final boxW = fitIn(imageWidth, imageOnly ? width - 2 * padding : width);
        final boxH = fitIn(imageHeight, height - 2 * padding);
        final ratio = (boxW / src.width) < (boxH / src.height)
            ? boxW / src.width
            : boxH / src.height;
        final dw = src.width * ratio;
        final dh = src.height * ratio;
        // Có chữ: sát lề trái; chỉ ảnh: giữa khung. Luôn căn giữa theo chiều
        // dọc — cùng trục giữa với khối chữ.
        final left = imageOnly ? (width - dw) / 2 : padding;
        canvas.drawImageRect(
          img,
          src,
          Rect.fromLTWH(left, (height - dh) / 2, dw, dh),
          Paint()..filterQuality = FilterQuality.high,
        );
        img.dispose();
        drewImageOnly = imageOnly;
        // Chữ bắt đầu ngay sau phần ảnh thật sự vẽ ra, không phải sau ô ảnh.
        textLeft = padding + dw + padding;
      } catch (_) {
        // Ảnh không đọc được: chỉ vẽ chữ.
      }
    }

    if (!drewImageOnly) {
      await _drawText(
        canvas,
        scale: scale,
        width: width,
        height: height,
        left: textLeft,
        lines: [
          if (signerName != null && signerName.isNotEmpty) (signerName, 9.0, true),
          if (signDate != null) ('Ngày: ${formatDate(signDate)}', 7.0, false),
          if (contact != null && contact.isNotEmpty) ('Email: $contact', 7.0, false),
          ('Location: ${location == null || location.isEmpty ? 'N/A' : location}', 7.0, false),
        ],
      );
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

  /// Các dòng (nội dung, cỡ chữ, đậm) từ [left], mỗi dòng cách nhau
  /// [lineStep]. Khối chữ căn giữa theo chiều dọc theo phần thật sự có nét
  /// (đo trên bản vẽ thử), không theo hộp dòng của font: hộp dòng chừa chỗ
  /// cho dấu chồng và chân chữ nên khối chữ trông lệch lên.
  static Future<void> _drawText(
    Canvas canvas, {
    required double scale,
    required double width,
    required double height,
    required double left,
    required List<(String, double, bool)> lines,
  }) async {
    final maxWidth = (width - left - padding).clamp(1.0, double.infinity);
    final painters = [
      for (final (text, size, bold) in lines)
        TextPainter(
          text: TextSpan(
            text: text,
            style: TextStyle(
              fontFamily: debugFontFamily,
              fontSize: size,
              color: const Color(0xFF000000),
              fontWeight: bold ? FontWeight.bold : FontWeight.normal,
            ),
          ),
          textDirection: TextDirection.ltr,
          maxLines: 1,
          ellipsis: '…',
        )..layout(maxWidth: maxWidth),
    ];
    final blockHeight = (painters.length - 1) * lineStep + painters.last.height;
    // Đỉnh và đáy phần có nét, tính từ đỉnh hộp dòng đầu (pt).
    var inkTop = 0.0, inkBottom = blockHeight;
    final ink = await _textInk(painters, scale, maxWidth, blockHeight);
    if (ink != null) (inkTop, inkBottom) = ink;
    var y = height / 2 - (inkTop + inkBottom) / 2;
    if (y + inkTop < padding / 2) y = padding / 2 - inkTop;
    for (final tp in painters) {
      tp.paint(canvas, Offset(left, y));
      y += lineStep;
      tp.dispose();
    }
  }

  /// Vẽ thử các dòng (đỉnh hộp dòng đầu ở 0) để đo đỉnh và đáy phần có nét
  /// (pt); `null` nếu không đo được.
  static Future<(double, double)?> _textInk(
      List<TextPainter> painters, double scale, double maxWidth, double blockHeight) async {
    // Lề để dấu chồng / chân chữ vượt ngoài hộp dòng vẫn nằm trong bản vẽ.
    const margin = 20.0;
    final rec = ui.PictureRecorder();
    final c = Canvas(rec)..scale(scale);
    var y = margin;
    for (final tp in painters) {
      tp.paint(c, Offset(0, y));
      y += lineStep;
    }
    final pic = rec.endRecording();
    final img = await pic.toImage(
        ((maxWidth + 2) * scale).ceil(), ((blockHeight + 2 * margin) * scale).ceil());
    pic.dispose();
    try {
      final r = await _inkRect(img);
      if (r == null) return null;
      return (r.top / scale - margin, r.bottom / scale - margin);
    } finally {
      img.dispose();
    }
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

  /// Vùng có nét (bỏ viền trong suốt hoặc trắng) của [img], nới 1–2 điểm
  /// ảnh; cả ảnh nếu ảnh trống hoặc không đọc được điểm ảnh.
  static Future<Rect> _inkBounds(ui.Image img) async {
    final full = Rect.fromLTWH(0, 0, img.width.toDouble(), img.height.toDouble());
    final r = await _inkRect(img);
    if (r == null) return full;
    return Rect.fromLTRB(
      (r.left - 1).clamp(0, img.width).toDouble(),
      (r.top - 1).clamp(0, img.height).toDouble(),
      (r.right + 1).clamp(0, img.width).toDouble(),
      (r.bottom + 1).clamp(0, img.height).toDouble(),
    );
  }

  /// Khung bao sát các điểm ảnh có nét của [img]; `null` nếu không có nét
  /// hoặc không đọc được điểm ảnh.
  static Future<Rect?> _inkRect(ui.Image img) async {
    final data = await img.toByteData(format: ui.ImageByteFormat.rawRgba);
    if (data == null) return null;
    final w = img.width, h = img.height;
    if (h == 0) return null;
    final stride = data.lengthInBytes ~/ h; // phòng khi hàng có đệm
    if (stride < w * 4) return null;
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
    if (maxX < 0) return null;
    return Rect.fromLTRB(
        minX.toDouble(), minY.toDouble(), maxX + 1.0, maxY + 1.0);
  }
}
