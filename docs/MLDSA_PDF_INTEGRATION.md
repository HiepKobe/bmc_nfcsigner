# Tích hợp ký PDF hậu lượng tử ML-DSA (S-USB Pro)

Tài liệu cho ứng dụng (client) muốn ký PDF bằng khoá **ML-DSA** trong USB token **S-USB Pro**, và
kiểm các chữ ký đó. Các API cũ (`signPdf`, `signPdfWithFingerprint`, PKCS#11…) giữ nguyên.

> **ML-DSA, không phải ML-KEM.** ML-DSA (FIPS 204) là thuật toán **chữ ký số**. ML-KEM (FIPS 203)
> dùng để trao đổi khoá, không ký được tài liệu, và plugin này chưa hỗ trợ.

---

## 1. Chọn kiểu ký

| | Ký lai (khuyên dùng) | Ký thuần ML-DSA |
|---|---|---|
| Hàm | `Nfcsigner.signPdfHybridMlDsa` | `Nfcsigner.signPdfWithMlDsa` |
| Khoá dùng | RSA/ECC trên thẻ **và** ML-DSA trong firmware | Chỉ ML-DSA |
| Trình đọc PDF hiện nay | Kiểm được phần RSA/ECC như chữ ký PAdES thường, bỏ qua phần ML-DSA | **Chưa kiểm được** (báo lỗi hoặc không đọc được chữ ký) |
| Kiểm phần ML-DSA | `PdfSignatureVerifier` của plugin | `PdfSignatureVerifier`, hoặc phần mềm hỗ trợ RFC 9882 |
| Số lần chạm vân tay | 2 | 1 |
| Chứng thư cần có | Chứng thư RSA/ECC ở khe ký của thẻ | Chứng thư X.509 ML-DSA (trong thiết bị, hoặc truyền vào) |
| Chuẩn | PAdES + thuộc tính riêng của BMC | RFC 9882 (CMS), RFC 9881 (X.509) |

Gửi tài liệu cho bên ngoài thì dùng **ký lai**.

## 2. Điều kiện

- S-USB Pro có firmware kèm applet PQC (AID `F0424D4350514301`), **đã sinh khoá ML-DSA** bằng công cụ
  cấp phát. Plugin không sinh khoá.
- Cắm **qua USB**: khoá ML-DSA nằm trong firmware của S-USB, không nằm trên thẻ, nên không dùng qua NFC.
- Ký lai cần thêm chứng thư RSA/ECC ở khe ký của applet OpenPGP (mặc định là applet vân tay
  `F0424D435047`).

Cấu hình nền tảng giống USB token vân tay, không cần thêm gì cho ML-DSA:

| Nền tảng | Cần có |
|---|---|
| Windows | Dịch vụ Smart Card (`SCardSvr`) đang chạy |
| Linux | `sudo apt install libpcsclite1 pcscd` |
| Android | Cắm qua OTG; plugin tự xin quyền USB |
| iOS 16+, macOS | Entitlement `com.apple.security.smartcard` |

Thêm plugin vào `pubspec.yaml` của ứng dụng:

```yaml
dependencies:
  nfcsigner:
    git: https://github.com/bmctechvn/nfcsigner   # hoặc  path: ../bmc_nfcsigner
```

## 3. Ký PDF

Mỗi hàm tự mở kết nối, ký, rồi đóng. Kết quả là `ServiceResult` như các API khác, không ném lỗi.

### Ký lai, mở khoá bằng vân tay

```dart
import 'package:nfcsigner/nfcsigner.dart';

final r = await Nfcsigner.signPdfHybridMlDsa(
  pdfBytes: pdf,
  reason: 'Ký duyệt',
  location: 'Hà Nội',
  signatureConfig: PdfSignatureConfig(
    signerName: 'Nguyễn Văn A',
    pageNumber: 1,
    x: 200, y: 700, width: 200, height: 50,
  ),
  onFingerprint: (p) => showBanner(p.message), // được gọi 2 lần: khoá trên thẻ, rồi khoá ML-DSA
);
if (r.isSuccess) {
  await File('signed.pdf').writeAsBytes(r.data!);
} else {
  handleError(r); // mục 6
}
```

Nên báo trước cho người dùng là phải chạm **hai lần**, và nhấc ngón giữa hai lần.

### Ký lai bằng PIN

```dart
// Hai applet cùng PIN:
await Nfcsigner.signPdfHybridMlDsa(pdfBytes: pdf, pin: pin);

// Hai applet khác PIN:
await Nfcsigner.signPdfHybridMlDsa(pdfBytes: pdf, pin: cardPin, mlDsaPin: mlDsaPin);

// Vân tay cho khoá trên thẻ, PIN cho khoá ML-DSA (chưa đăng ký ngón ở applet ML-DSA):
await Nfcsigner.signPdfHybridMlDsa(pdfBytes: pdf, mlDsaPin: mlDsaPin, onFingerprint: onPrompt);
```

> ⚠️ Applet OpenPGP và applet ML-DSA giữ **PIN và ngón tay riêng**. Đổi PIN hoặc đăng ký ngón ở bên này
> không ảnh hưởng bên kia. PIN sai bị trừ một lượt thử ở đúng applet đó, nên nếu ứng dụng cho phép
> hai PIN khác nhau thì phải hỏi riêng và truyền `mlDsaPin`.

### Ký thuần ML-DSA

```dart
final r = await Nfcsigner.signPdfWithMlDsa(
  pdfBytes: pdf,
  signatureConfig: PdfSignatureConfig(signerName: 'Nguyễn Văn A'),
  onFingerprint: (p) => showBanner(p.message), // một lần chạm; hoặc pin: '…'
  // certificate: mlDsaCertDer,                // bỏ trống: dùng chứng thư trong thiết bị
);
```

### Tham số

| Tham số | Ý nghĩa |
|---|---|
| `pdfBytes` | PDF gốc. Chữ ký có sẵn vẫn hợp lệ (cập nhật tăng dần). Không hỗ trợ PDF có mật khẩu |
| `reason`, `location` | Ghi vào chữ ký. Mặc định `'Ký duyệt!'` và rỗng |
| `signatureConfig` | Vị trí, ảnh, tên người ký… như `signPdf`. Bỏ trống thì dùng khung mặc định của `PdfSignatureConfig` |
| `onFingerprint` | Lời nhắc chạm cảm biến, gọi ngay trước khi thiết bị chờ ngón tay (khoảng 10 giây) |
| `pin` | Ký bằng PIN thay cho vân tay. Ký lai: dùng cho cả hai applet |
| `mlDsaPin` | *Chỉ ký lai*: PIN của applet ML-DSA khi khác `pin` |
| `certificate` | *Chỉ ký thuần*: chứng thư ML-DSA (DER). Phải là của khoá trong thiết bị |
| `mlDsaCertificate` | *Chỉ ký lai*: chứng thư ML-DSA đính kèm, không bắt buộc. Bỏ trống thì lấy trong thiết bị nếu có |
| `openPgpAid` | *Chỉ ký lai*: applet giữ khoá RSA/ECC. Dùng `'D27600012401'` cho applet OpenPGP thường (khi đó phải có `pin`) |
| `chain` | Các chứng thư CA (DER) đính kèm |
| `readerHint` | Windows/Linux: chọn đầu đọc theo một phần tên, ví dụ `'S-USB'` |

## 4. Kiểm tra trước khi ký

```dart
final s = await Nfcsigner.getMlDsaStatus(); // không cần PIN
if (s.status == CardStatus.appletNotSelected) {
  // Thiết bị không hỗ trợ ML-DSA: ẩn tính năng, dùng signPdfWithFingerprint / signPdf
} else if (s.isSuccess) {
  final st = s.data!;
  st.hasKey;                // đã sinh khoá ML-DSA chưa
  st.parameterSet?.label;   // 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87'
  st.canSignWithFinger;     // ký được bằng vân tay ngay
  st.canSignWithPin;        // ký được bằng PIN
  st.fingerprintTriesLeft;  // số lần thử còn lại
  st.pinTriesLeft;
}
```

Trạng thái này chỉ nói về applet **ML-DSA**. Với ký lai, trạng thái vân tay của khoá trên thẻ đọc bằng
`Nfcsigner.getFingerprintStatus()`.

## 5. Kiểm chữ ký

Chạy hoàn toàn trên máy, không cần thiết bị. Dùng được cho cả PDF ký bằng `signPdfWithFingerprint`.

```dart
for (final c in PdfSignatureVerifier.verify(signedPdf)) {
  print('${c.signerCommonName} · ${c.algorithm}'); // 'Nguyễn Văn A · RSA-2048'
  print(c.signatureValid);    // chữ ký chính đúng và tài liệu không bị sửa
  print(c.hybridValid);       // ký lai: cả RSA/ECC và ML-DSA đều đúng
  print(c.postQuantumValid);  // có chữ ký ML-DSA đúng (lai hoặc thuần)
  print(c.coversWholeFile);   // false: có nội dung thêm vào sau khi ký (ví dụ chữ ký thứ hai)
}
```

Phần ML-DSA của chữ ký lai (`c.pqc`):

| `PdfPqcStatus` | Ý nghĩa |
|---|---|
| `valid` | Chữ ký ML-DSA đúng |
| `invalid` | Có nhưng sai. **Không chấp nhận** |
| `stripped` | Đã bị gỡ khỏi file sau khi ký. **Không chấp nhận** |
| `absent` | Không phải chữ ký lai (chữ ký thường, hoặc thuần ML-DSA) |

Với chữ ký lai, hãy xét `hybridValid`, đừng chỉ xét `signatureValid` hoặc riêng `pqc`: nếu tài liệu bị sửa
thì `signatureValid` là `false` trong khi `pqc` vẫn có thể là `valid`.

> ⚠️ `PdfSignatureVerifier` chỉ kiểm toán học và toàn vẹn tài liệu. Nó **không** kiểm chứng thư có do CA tin
> cậy cấp hay không, còn hạn hay đã thu hồi, và không có dấu thời gian (TSA). Ứng dụng phải tự quyết định
> tin chứng thư nào:

```dart
final cert = X509Certificate(c.certificate!);
final trusted = cert.isValidAt(DateTime.now()) &&
    cert.verifySignature(X509Certificate.parse(caPemOrDer)); // chỉ kiểm một mắt xích
```

## 6. Xử lý lỗi

| Tình huống | `ServiceResult` | Nên làm |
|---|---|---|
| Không có applet ML-DSA (firmware cũ, không phải S-USB Pro, đang dùng NFC) | `status == appletNotSelected` | Dùng cách ký thường |
| Chưa sinh khoá ML-DSA | `operationNotSupported`, `sw1 == 0x69`, `sw2 == 0x85` | Đưa tới nơi cấp phát |
| Chưa có chứng thư (ML-DSA khi ký thuần, RSA/ECC khi ký lai) | `operationNotSupported` | Ký thuần: truyền `certificate`. Ký lai: nạp chứng thư cho thẻ |
| Vân tay không khớp, hoặc hết giờ chờ chạm (cũng mất một lượt) | `fingerprintFailure == noMatch`, `retriesLeft` | Thử lại |
| Hết lượt vân tay | `fingerprintFailure == blocked` | Ký bằng PIN, hoặc nhờ quản trị |
| Chưa đăng ký ngón | `fingerprintFailure == notEnrolled` | Ký bằng PIN, hoặc đăng ký (mục 7) |
| Sai PIN | `authError`, `retriesLeft`; `message` ghi `PIN ML-DSA` nếu sai PIN của applet ML-DSA | Hỏi lại PIN. Đừng tự thử lại |
| PDF hỏng hoặc có mật khẩu, trang không tồn tại, chứng thư sai | `invalidParameters` | Báo `message` |
| Chữ ký trả về không khớp khoá hoặc chứng thư | `integrityError` | Không lưu file, kiểm tra thiết bị |

```dart
void handleError(ServiceResult r) {
  switch (r.fingerprintFailure) {
    case FingerprintFailure.noMatch:
      showError('Vân tay không khớp, còn ${r.retriesLeft} lần');
    case FingerprintFailure.blocked || FingerprintFailure.notEnrolled:
      askPinThenRetry();
    default:
      showError(r.message); // câu tiếng Việt dựng sẵn
  }
}
```

Ký lai làm lần lượt hai chữ ký. Nếu phần ML-DSA lỗi thì cả thao tác lỗi và không có PDF nào được trả về;
ký lại sẽ phải mở khoá từ đầu.

## 7. Dùng `PqcCard` trực tiếp

`PqcCard` cho những việc khác trên applet ML-DSA: ký dữ liệu bất kỳ, PIN, vân tay, chứng thư. Các hàm này
**ném** `PgpCardException` thay vì trả `ServiceResult`. Luôn `close()` khi xong.

```dart
final pqc = await PqcCard.connect(onFingerprint: (p) => showBanner(p.message));
try {
  // Ký dữ liệu bất kỳ và kiểm trên máy
  final key = await pqc.getPublicKey();
  final sig = await pqc.signWithFingerprint(data);      // hoặc pqc.sign(data, pin: pin)
  final ok = key.verify(data, sig);

  // Ký nhiều PDF trong một kết nối (mỗi chữ ký vẫn cần một lần chạm hoặc PIN)
  final signed = await PdfSigner.signMlDsaWithCard(
    pqc: pqc,
    pdf: pdf,
    info: PdfSignatureInfo(
      reason: 'Ký duyệt',
      appearance: PdfSignatureConfig(signerName: 'Nguyễn Văn A'), // bỏ đi: chữ ký không có hình
    ),
  );
} on PgpCardException catch (e) {
  showError(e.message); // e.status, e.fingerprint, e.retriesLeft, e.sw
} finally {
  await pqc.close();
}
```

| Hàm | Cần | Việc |
|---|---|---|
| `readStatus()`, `readPinStatus()`, `getPublicKey()`, `readCertificate()` | — | Đọc |
| `sign(data, pin:)`, `signWithFingerprint(data)` | PIN / vân tay | Ký, `data` dài tuỳ ý |
| `enrollFingerprint(pin:)`, `deleteFingerprint(pin:)` | PIN | Một ngón, riêng với FIDO2 và applet vân tay |
| `changePin(cũ, mới)` | PIN | PIN mới 6–32 byte |
| `setFingerprintPolicy(mode, adminPin:, maxTries:)` | PIN quản trị | Chế độ mở khoá; cũng gỡ khoá vân tay |
| `resetPinWithAdminPin(adminPin:, newPin:)`, `changeAdminPin`, `deleteAllFingerprints` | PIN quản trị | Quản trị |
| `writeCertificate(der, adminPin:)`, `deleteCertificate(adminPin:)` | PIN quản trị | Chứng thư ML-DSA, tối đa 12288 byte |

**Đăng ký ngón tay:** người dùng chạm 5 lần (4 mẫu và 1 xác nhận) nhưng `onFingerprint` chỉ được gọi **một
lần** lúc bắt đầu. Giao diện cần tự nhắc nhấc và đặt lại ngón cho tới khi hàm trả về. Ngón cũ bị xoá ngay
khi bắt đầu. Khi hỏng, `e.enrollStop` cho biết dừng ở bước nào (`stage`, `sample`) và mã lỗi cảm biến
(`sensorCode`, `null` với firmware cũ); không cần tách từ `e.message`.

Có sẵn nguồn khoá khác (HSM…) thì dùng `PdfSigner.sign` / `PdfSigner.signMlDsa` với hàm ký tự cung cấp.

## 8. Lưu ý

- Mỗi lúc chỉ mở **một** kết nối tới thiết bị. Đóng `PqcCard`, `FingerprintToken`, `OpenPgpCard` trước khi
  gọi các hàm `Nfcsigner.*`.
- File ký lớn hơn bình thường: riêng chữ ký ML-DSA là 2420 / 3309 / 4627 byte (44 / 65 / 87), cộng khoá công
  khai và chứng thư.
- Phần ML-DSA trong chữ ký lai là **định dạng riêng**, chưa có chuẩn PAdES lai. Bên nhận muốn kiểm phần này
  phải dùng plugin này (hoặc `nfcsigner` ≥ 3.3, cùng định dạng).
- Ứng dụng có `import 'dart:io'` hoặc gói `x509` cũng có lớp tên `X509Certificate`: nếu trùng tên, import
  một bên với `hide X509Certificate` hoặc `as`.

<details>
<summary>Cấu trúc chữ ký lai (cho bên muốn tự viết bộ kiểm)</summary>

Một CMS SignedData, SubFilter `ETSI.CAdES.detached`, ký bằng khoá RSA/ECC, thêm hai thuộc tính dưới cung OID
`2.25.338159841255162955107863158408281376107`:

- `.1`, thuộc tính **được ký**: `SEQUENCE { AlgorithmIdentifier ML-DSA, OCTET STRING SHA-256(SPKI ML-DSA) }`.
  Chữ ký RSA/ECC vì thế cam kết có một chữ ký ML-DSA của đúng khoá đó; gỡ đi là phát hiện được.
- `.2`, thuộc tính **không ký**: `SEQUENCE { INTEGER 1, SPKI ML-DSA, OCTET STRING chữ ký }`. Chữ ký ML-DSA
  tính trên DER của `signedAttrs` (tag SET `0x31`), context `BMC-PDF-HYBRID-v1`.

</details>

## 9. Kiểm thử

```bash
flutter test test/pqc test/pdf test/mldsa_pdf_api_test.dart   # thiết bị giả lập, vector NIST ACVP

# S-USB Pro thật (Windows/Linux), đã sinh khoá ML-DSA:
NFCSIGNER_LIVE_PQC=1 flutter test test/pqc/pqc_live_test.dart                      # vân tay
NFCSIGNER_LIVE_PQC=1 NFCSIGNER_PIN=… flutter test test/pqc/pqc_live_test.dart      # PIN
```

Example: biểu tượng ổ khoá trên thanh tiêu đề mở trang thử ký lai, ký thuần, kiểm chữ ký và quản lý ngón.
