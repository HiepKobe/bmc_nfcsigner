import 'dart:io';
import 'dart:ui' as ui;

import 'package:flutter/painting.dart';
import 'package:flutter/services.dart';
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

/// Khung bao (theo điểm ảnh) của các điểm thoả [test].
Rect _bounds(PdfAppearanceImage a, bool Function(int r, int g, int b) test) {
  var minX = a.width, minY = a.height, maxX = -1, maxY = -1;
  for (var y = 0; y < a.height; y++) {
    for (var x = 0; x < a.width; x++) {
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

bool _dark(int r, int g, int b) => r < 100 && g < 100 && b < 100;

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
      signerName: 'Nguyễn Văn A',
      signDate: DateTime(2026, 12, 9, 10),
    );

    final image = _bounds(a, (r, g, b) => r > 200 && g < 80 && b < 80);
    final text = _bounds(a, _dark);

    expect(image.isEmpty, isFalse);
    expect(text.isEmpty, isFalse);
    // Nét ký bắt đầu ở lề trái (5 pt), không trôi sang phải theo viền trong suốt.
    expect(image.left / scale, closeTo(5, 1));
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
      signerName: 'A',
    );
    final image = _bounds(a, (r, g, b) => r > 200 && g < 80 && b < 80);
    expect(image.left / 3, closeTo(5, 1));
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
      imageWidth: 190,
      imageHeight: 90,
      imageOnly: true,
      signerName: '',
      signDate: DateTime(2026, 12, 9, 10),
      location: 'Hà Nội',
    );
    final image = _bounds(a, (r, g, b) => r > 200 && g < 80 && b < 80);
    // Nét 140:60 vừa ô 190 x 90 theo chiều ngang (trừ 1px chừa quanh nét), giữa khung.
    expect(image.width / scale, closeTo(190, 4));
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
    for (final (name, date, contact) in [
      (null, null, null), // chỉ dòng Location
      ('Nguyễn Văn A', DateTime(2026, 12, 9, 10), 'a@bmc.vn'),
    ]) {
      final a = await SignatureAppearanceRenderer.render(
          width: 200, height: 100, scale: 3,
          signerName: name, signDate: date, contact: contact, location: 'Hà Nội');
      final text = _bounds(a, _dark);
      expect(text.isEmpty, isFalse);
      expect(text.center.dy / 3, closeTo(50, 3), reason: '$name');
      expect(text.left / 3, closeTo(5, 2));
    }
  });

  test('font thật: khối chữ căn giữa theo nét, kể cả dấu chồng tiếng Việt', () async {
    // Font thật thay cho font thử nghiệm (ô vuông): hộp dòng của font chừa chỗ
    // cho dấu chồng và chân chữ, nên căn theo hộp dòng sẽ lệch lên.
    final loader = FontLoader('TestHelvetica')
      ..addFont(File('android/src/main/assets/fonts/Helvetica.ttf')
          .readAsBytes()
          .then((b) => ByteData.sublistView(b)))
      ..addFont(File('android/src/main/assets/fonts/Helvetica-Bold.ttf')
          .readAsBytes()
          .then((b) => ByteData.sublistView(b)));
    await loader.load();
    SignatureAppearanceRenderer.debugFontFamily = 'TestHelvetica';
    addTearDown(() => SignatureAppearanceRenderer.debugFontFamily = null);
    for (final (name, height) in [('Nguyễn Văn Ấn', 50.0), ('Tran Van B', 80.0)]) {
      const scale = 8.0;
      final a = await SignatureAppearanceRenderer.render(
          width: 200, height: height, scale: scale,
          signerName: name, signDate: DateTime(2026, 12, 10, 10),
          contact: 'a@b.vn', location: 'Hanoi');
      final text = _bounds(a, (r, g, b) => r < 200 && g < 200 && b < 200);
      final top = text.top / scale, bottom = height - text.bottom / scale;
      expect(top, closeTo(bottom, 0.5), reason: '$name: trên $top, dưới $bottom');
    }
  });

  test('không vẽ viền khung', () async {
    final a = await SignatureAppearanceRenderer.render(
        width: 200, height: 100, scale: 3, signerName: 'A', location: 'Hà Nội');
    // Hàng / cột sát mép khung đều trong suốt.
    for (var x = 0; x < a.width; x++) {
      expect(a.alpha[x], 0);
      expect(a.alpha[(a.height - 1) * a.width + x], 0);
    }
    for (var y = 0; y < a.height; y++) {
      expect(a.alpha[y * a.width], 0);
      expect(a.alpha[y * a.width + a.width - 1], 0);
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
