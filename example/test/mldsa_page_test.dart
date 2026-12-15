import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:nfcsigner_example/mldsa_page.dart';

void main() {
  testWidgets('trang ML-DSA dựng được và có đủ các hình thức ký', (t) async {
    await t.binding.setSurfaceSize(const Size(900, 1600));
    await t.pumpWidget(const MaterialApp(home: MlDsaPage()));
    expect(find.text('Ký ML-DSA bằng vân tay'), findsOneWidget);
    expect(find.text('Ký lai (RSA/ECC + ML-DSA)'), findsOneWidget);
    expect(find.text('Ký thuần ML-DSA (RFC 9882)'), findsOneWidget);
    expect(find.text('Đọc chứng thư trong thiết bị'), findsOneWidget);
    await t.tap(find.byType(Switch));
    await t.pump();
    expect(find.text('Ký ML-DSA bằng PIN'), findsOneWidget);
    // Chưa chọn PDF: báo trong nhật ký, không gọi thiết bị.
    await t.tap(find.text('Ký thuần ML-DSA (RFC 9882)'));
    await t.pumpAndSettle();
    expect(find.text('Chọn file PDF trước.'), findsOneWidget);
  });
}
