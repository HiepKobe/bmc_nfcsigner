# Tích hợp USB token vân tay (S-USB Pro)

Tài liệu cho ứng dụng muốn **ký số bằng vân tay** trên USB token **S-USB Pro** của BMC, và
**quản lý vân tay** (đăng ký, xoá, chính sách, ghép cặp) ngay trong ứng dụng.

Các API cũ (`generateSignature`, `signPdf`, `signXml`, PKCS#11…) giữ nguyên. Vân tay là một nhóm
hàm mới dùng song song.

---

## 1. S-USB Pro và applet vân tay

S-USB Pro mang **hai** applet OpenPGP trên cùng một thẻ:

| Applet | AID | Mở khoá bằng | API |
|---|---|---|---|
| OpenPGP thường | `D27600012401` | PIN | `Nfcsigner.signPdf(appletID: 'D27600012401', pin: …)` … (không đổi) |
| BMC có vân tay | `F0424D435047` (`OpenPgpCard.bmcFingerprintAid`) | Vân tay, hoặc PIN | `FingerprintToken`, `Nfcsigner.signPdfWithFingerprint` … (mới) |

- **Một ngón** dùng chung cho cả ký, giải mã và xác thực. Ngón lưu ở vùng riêng của cảm biến,
  tách khỏi ngón của FIDO2: đăng ký qua FIDO2 không thay được ngón này.
- **Một chế độ mở khoá chung** do quản trị đặt:

  | `FingerprintMode` | Ý nghĩa |
  |---|---|
  | `pinOnly` | Chỉ PIN, như thẻ thường |
  | `pinOrFinger` (mặc định) | PIN **hoặc** vân tay. Nhập đúng PIN cũng mở khoá vân tay đã bị khoá |
  | `fingerOnly` | Chỉ vân tay (vẫn cần PIN để đăng ký ngón) |

- Mỗi lần ký là một lần chạm: thẻ không giữ trạng thái "đã xác thực bằng vân tay".
- Thẻ chỉ tin kết quả cảm biến của S-USB **đã ghép cặp** với nó (khoá ghép cặp riêng từng máy,
  S-USB tự sinh và tự ghi vào thẻ, không đi qua máy tính).
- Cảm biến nằm trên S-USB: vân tay chỉ dùng được khi cắm **S-USB qua USB**. Qua NFC, hoặc đầu
  đọc thường, thao tác vân tay báo `FingerprintFailure.noSensor`: hãy ký bằng PIN.

## 2. Nền tảng

| Nền tảng | Kết nối | Ghi chú |
|---|---|---|
| Windows | PC/SC (WinSCard) qua `dart:ffi` | Dịch vụ Smart Card (`SCardSvr`) phải chạy |
| Linux | PC/SC (pcsclite) qua `dart:ffi` | `sudo apt install libpcsclite1 pcscd`; nếu `scdaemon` của GnuPG giữ thẻ: `gpgconf --kill scdaemon` |
| Android | USB-CCID (OTG) nếu đang cắm, không thì NFC | Xin quyền USB tự động lần đầu |
| iOS 16+ | USB (TKSmartCard), không thì NFC | Entitlement `com.apple.security.smartcard`; thêm `F0424D435047` vào `select-identifiers` (xem dưới) |
| macOS | CryptoTokenKit (tự đi qua tunnel CCID của S-USB) | Entitlement `com.apple.security.smartcard` |

**iOS** — `ios/Runner/Info.plist`:

```xml
<key>com.apple.developer.nfc.readersession.iso7816.select-identifiers</key>
<array>
  <string>D27600012401</string>
  <string>F0424D435047</string> <!-- applet vân tay -->
</array>
```

**macOS** — `DebugProfile.entitlements` và `Release.entitlements`:

```xml
<key>com.apple.security.smartcard</key>
<true/>
```

## 3. Ký nhanh (một hàm)

Mỗi hàm tự mở kết nối tới applet vân tay, làm việc, rồi đóng. Kết quả là `ServiceResult` như các
API khác.

```dart
import 'package:nfcsigner/nfcsigner.dart';

final r = await Nfcsigner.signPdfWithFingerprint(
  pdfBytes: pdf,
  reason: 'Ký duyệt',
  location: 'Hà Nội',
  signatureConfig: PdfSignatureConfig(signerName: 'Nguyễn Văn A', x: 200, y: 700),
  onFingerprint: (p) => showBanner(p.message), // "Chạm ngón tay lên cảm biến để ký"
);
if (r.isSuccess) {
  save(r.data!);
} else {
  handleError(r); // xem mục 6
}
```

| Hàm | Việc |
|---|---|
| `Nfcsigner.getFingerprintStatus()` | Trạng thái vân tay (không cần PIN) |
| `Nfcsigner.fingerprintSign(dataToSign: digestInfo)` | Ký DigestInfo → `(signature, certificate)` |
| `Nfcsigner.signPdfWithFingerprint(pdfBytes: …)` | Ký PDF |
| `Nfcsigner.signXmlWithFingerprint(xmlContent: …)` | Ký XML (XML-DSig; khoá EC tự dùng `ecdsa-sha256`) |

Mọi hàm ký nhận thêm `pin:` — khi có, ký bằng **PIN** trên cùng applet thay cho vân tay (đường
lui khi vân tay bị khoá hoặc không có cảm biến).

Chứng thư lấy từ khe ký của applet vân tay (`readCertificate(CardKeySlot.signature)`). Token
chưa nạp chứng thư thì hàm báo `operationNotSupported` **trước** khi bắt người dùng chạm cảm
biến. Chữ ký được kiểm bằng khoá công khai của thẻ và bằng chứng thư trước khi ghi vào PDF.

## 4. Quản lý vân tay (`FingerprintToken`)

Nhiều thao tác trong một kết nối: mở `FingerprintToken`, dùng, rồi `close()`.

```dart
final opened = await FingerprintToken.open(onFingerprint: (p) => showBanner(p.message));
if (!opened.isSuccess) return showError(opened.message);
final token = opened.data!;
try {
  final st = token.status; // FingerprintStatus đọc lúc kết nối
  print('${st.mode} · enrolled=${st.isEnrolled} · ${st.triesLeft}/${st.maxTries} · paired=${st.paired}');

  if (!st.paired) {
    await token.pairWithDevice(adminPin: adminPin); // quản trị, một lần
  }
  if (!st.isEnrolled) {
    await token.enroll(pin: pin); // 4 lần chạm + 1 lần xác nhận
  }
  final pdf1 = await token.signPdf(pdfBytes: a);
  final pdf2 = await token.signPdf(pdfBytes: b); // mỗi chữ ký một lần chạm
} finally {
  await token.close();
}
```

Hoặc `FingerprintToken.run((token) => …)` để tự đóng.

### Người dùng (PIN người dùng)

| Hàm | Việc |
|---|---|
| `status` / `readStatus()` | `FingerprintStatus`: `mode`, `isEnrolled`, `triesLeft`, `maxTries`, `paired`, `isBlocked`, `canUseFinger` |
| `enroll(pin:)` | Đăng ký ngón (đăng ký lại là thay ngón cũ). `onFingerprint` báo từng bước: `touchSample` (1..4), `retrySample`, `touchToConfirm` |
| `deleteFingerprint(pin:, slot: 0)` | Xoá ngón |
| `readPinStatus()` | Số lần thử PIN còn lại |
| `readCertificate()` | Chứng thư khoá ký (DER) |
| `sign(digestInfo, pin?)`, `signPdf(…)`, `signXml(…)` | Ký |

### Quản trị (PIN quản trị, 8–127 ký tự)

| Hàm | Việc |
|---|---|
| `setPolicy(adminPin:, mode:, maxTries: 5)` | Đặt chế độ mở khoá chung và số lần thử (1–15). Cũng là cách **mở khoá vân tay** đã bị khoá |
| `deleteAllFingerprints(adminPin:)` | Xoá mọi ngón |
| `pairWithDevice(adminPin:)` | Ghép thẻ với S-USB đang cắm (lúc phát hành, hoặc khi đổi S-USB / S-USB bị factory reset) |

Trạng thái PIN quản trị được huỷ ngay sau mỗi thao tác.

### Lời nhắc chạm cảm biến

Lệnh chờ ngón tay chặn vài giây. `onFingerprint` được gọi **ngay trước** lệnh đó:

```dart
onFingerprint: (p) {
  // p.step: touchToSign, touchToDecrypt, touchToAuthenticate,
  //         touchSample (p.sample / p.samples), retrySample, touchToConfirm
  // p.message: câu tiếng Việt dựng sẵn
  setState(() => banner = p.message);
}
```

Trên Android qua NFC, lời nhắc **chạm thẻ** (khác lời nhắc chạm cảm biến) đến từ
`CardPrompt.events`, như các API cũ.

## 5. Dùng `OpenPgpCard` trực tiếp

`token.card` là `OpenPgpCard` bên dưới, cho những việc `FingerprintToken` chưa bọc:

```dart
final card = token.card;
await card.unwrapKeyWithFingerprint(blob, context: 'myapp/vault/v1'); // giải mã bằng vân tay
await card.authenticateWithFingerprint(challengeDigest);             // xác thực (khoá AUT)
await card.changePin(oldPin, newPin);
```

Hoặc kết nối thẳng: `OpenPgpCard.connect(aid: OpenPgpCard.bmcFingerprintAid, onFingerprint: …)`.
Hàm ném `PgpCardException` (có `.fingerprint`, `.retriesLeft`, `.sw`, `.enrollStop`).

## 6. Xử lý lỗi

`ServiceResult` có thêm ba trường:

- `fingerprintFailure` — `FingerprintFailure?`, khác `null` khi lỗi đến từ vân tay;
- `retriesLeft` — số lần thử còn lại (vân tay hoặc PIN);
- `enrollStop` — `FingerprintEnrollStop?`, đăng ký vân tay dừng ở đâu: `stage` (`captureSample`, `confirm`…) và
  `sample`. `sensorCode` là `null` vì applet này không gửi mã cảm biến.

| `fingerprintFailure` | Khi nào | Nên làm |
|---|---|---|
| `notEnrolled` | Chưa có ngón | Mời đăng ký: `enroll(pin:)` |
| `noMatch` | Ngón không khớp (hoặc hết giờ chờ chạm) | Thử lại; còn `retriesLeft` lần |
| `blocked` | Hết lượt | Ký bằng `pin:` (ở `pinOrFinger`, PIN đúng mở khoá vân tay), hoặc quản trị `setPolicy` |
| `notPaired` | Thẻ chưa ghép với S-USB này / khoá ghép cặp khác | Quản trị `pairWithDevice` |
| `noSensor` | Đầu đọc không có cảm biến (NFC, đầu đọc thường, firmware S-USB cũ) | Ký bằng `pin:` |
| `sensorError` | Cảm biến không đọc được ngón khi đăng ký | Đăng ký lại |

```dart
final r = await token.signPdf(pdfBytes: pdf);
switch (r.fingerprintFailure) {
  case null when r.isSuccess: save(r.data!);
  case FingerprintFailure.notEnrolled: await askToEnroll();
  case FingerprintFailure.noMatch: showError('Vân tay không khớp, còn ${r.retriesLeft} lần');
  case FingerprintFailure.blocked || FingerprintFailure.noSensor:
    final pin = await askPin();
    final again = await token.signPdf(pdfBytes: pdf, pin: pin);
  default: showError(r.message);
}
```

Các lỗi khác dùng `CardStatus` như cũ (`authError` sai PIN, `noCardFound`, `appletNotSelected`
khi thẻ không có applet vân tay, `userCanceled`…).

## 7. Lưu ý

- Mỗi lúc chỉ mở **một** kết nối tới thẻ. Đóng `FingerprintToken` trước khi gọi API cũ
  (`Nfcsigner.signPdf`…); trên Android/iOS, lệnh cũ gọi khi transport đang mở nhận lỗi `BUSY`.
- `close()` huỷ trạng thái PIN trên thẻ; kết nối tự đóng sau 5 phút rảnh (`idleTimeout`).
- Khoá riêng không rời thẻ. Ký PDF dùng SHA-256; khoá EC hỗ trợ P-256, P-384 trong PDF/XML.

## 8. Kiểm thử

```bash
flutter test test/fingerprint_token_test.dart test/openpgp   # thẻ giả lập
# Phần cứng thật (Windows/Linux, cắm S-USB Pro; chạm cảm biến khi được nhắc):
NFCSIGNER_LIVE_FP=1 NFCSIGNER_PIN=123456 NFCSIGNER_ADMIN=12345678 \
  flutter test test/openpgp/fingerprint_live_test.dart
```

Example: bấm biểu tượng vân tay trên thanh tiêu đề để thử toàn bộ luồng (kết nối, đăng ký, ký
dữ liệu / PDF / XML bằng vân tay hoặc PIN, quản trị).
