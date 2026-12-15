# nfcsigner

[![pub version](https://img.shields.io/pub/v/nfcsigner.svg)](https://pub.dev/packages/nfcsigner)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](https://opensource.org/licenses/MIT)

Một plugin Flutter để giao tiếp với thẻ thông minh BCard (chuẩn OpenPGP): ký số, giải mã, lấy khóa công khai và certificate qua NFC hoặc đầu đọc USB/PC-SC trên Android, iOS, macOS, Windows và Linux.

## ✨ Tính năng

* Tạo chữ ký số từ dữ liệu đã được băm (`DigestInfo`).
* Lấy khóa công khai RSA.
* Đọc Certificate của chủ thẻ.
* Giải mã RSA (PSO:DECIPHER) và ký bằng khóa xác thực (`internalAuthenticate`).
* Ký PDF (CMS/PAdES cơ bản) và ký XML (XML-DSig enveloped, C14N 1.0 / Exclusive C14N).
* Xử lý tự động các phản hồi APDU gồm nhiều phần (`GET RESPONSE`).
* API đơn giản, dễ sử dụng với các `enum` và lớp `ServiceResult` chi tiết.

## 🚀 Bắt đầu

Plugin này yêu cầu thiết bị phải có phần cứng NFC và được bật.

## ⚙️ Cài đặt

Thêm dependency này vào file `pubspec.yaml` của dự án Flutter của bạn:

```yaml
dependencies:
  nfcsigner: ^2.1.0
```
Hoặc get package qua github:
```yaml
dependencies:  
  nfcsigner:
    git:
      url: https://github.com/bmctechvn/nfcsigner.git
      ref: main # Hoặc một branch/tag cụ thể
```
Sau đó, chạy `flutter pub get`.

## 🛠 Cấu hình Bắt buộc

Bạn **bắt buộc** phải thực hiện các bước cấu hình native sau cho từng nền tảng.

### Android

Thêm quyền sử dụng NFC vào file `android/app/src/main/AndroidManifest.xml`:

```xml
<uses-permission android:name="android.permission.NFC" />
```

### iOS

1.  **Mở dự án iOS bằng Xcode:** Mở file `ios/Runner.xcworkspace`.
2.  **Thêm Capability:**
    * Đi đến tab `Signing & Capabilities`.
    * Nhấn `+ Capability`.
    * Tìm và thêm `Near Field Communication Tag Reading`.
3.  **Thêm mô tả quyền:** Mở file `ios/Runner/Info.plist` và thêm cặp key-value sau:
    ```xml
    <key>NFCReaderUsageDescription</key>
    <string>Sử dụng NFC để giao tiếp với thẻ thông minh của bạn.</string>
    ```

#### USB Smart Card Support (iOS 16+)

Plugin hỗ trợ ký số qua USB với đầu đọc CCID. Để kích hoạt:

1.  **Thêm Smartcard Entitlement:**
    * Tạo hoặc mở file `ios/Runner/Runner.entitlements`
    * Thêm entitlement sau:
    ```xml
    <key>com.apple.security.smartcard</key>
    <true/>
    ```

2.  **Yêu cầu phần cứng:**
    * iPhone với USB-C (iPhone 15+): Kết nối trực tiếp với đầu đọc CCID
    * iPhone với Lightning: Cần Lightning to USB adapter + powered USB hub
    
> **Lưu ý:** Plugin tự động ưu tiên USB khi phát hiện đầu đọc được kết nối. Nếu không có USB reader, sẽ fallback về NFC.

## 👨‍💻 Hướng dẫn sử dụng

Dưới đây là một ví dụ đầy đủ về cách sử dụng plugin.

```dart
import 'package:flutter/material.dart';
import 'package:nfcsigner/nfcsigner.dart';
import 'dart:convert';
import 'dart:typed_data';

// Hàm helper để băm dữ liệu và tạo DigestInfo (bạn nên có hàm này)
Uint8List createSha256DigestInfo(Uint8List dataToHash) {
  // ... (logic băm và tạo DigestInfo)
  return ...;
}


class MyCardScreen extends StatefulWidget {
  // ...
}

class _MyCardScreenState extends State<MyCardScreen> {
  String _status = "Sẵn sàng";
  
  Future<void> signData() async {
    setState(() { _status = "Đang chuẩn bị dữ liệu..."; });
    
    // 1. Chuẩn bị dữ liệu cần ký
    final originalMessage = Uint8List.fromList(utf8.encode('Dữ liệu cần ký'));
    final digestInfo = createSha256DigestInfo(originalMessage);

    setState(() { _status = "Vui lòng chạm thẻ..."; });

    // 2. Gọi hàm ký
    final result = await Nfcsigner.generateSignature(
      appletID: 'D27600012401', // AID của applet OpenPGP
      pin: '123456',
      dataToSign: digestInfo,
      keyIndex: 0,
    );
    
    // 3. Xử lý kết quả
    setState(() {
      if (result.isSuccess) {
        _status = "Ký thành công! Chữ ký: ${result.data}";
      } else {
        _status = "Lỗi: ${result.message} (Mã thẻ: ${result.sw1?.toRadixString(16)}${result.sw2?.toRadixString(16)})";
      }
    });
  }

  Future<void> getPublicKey() async {
    setState(() { _status = "Vui lòng chạm thẻ..."; });
    
    final result = await Nfcsigner.getRsaPublicKey(
      appletID: 'D27600012401',
      keyRole: KeyRole.signature,
    );

    setState(() {
      if (result.isSuccess) {
        _status = "Lấy khóa công khai thành công!";
        // Xử lý result.data (là một Uint8List)
      } else {
        _status = "Lỗi: ${result.message}";
      }
    });
  }

  // ... (Build method với các nút bấm gọi các hàm trên)
}
```

## 🗺 Hỗ trợ theo nền tảng

| Chức năng | Android | iOS | macOS | Windows | Linux |
|---|:-:|:-:|:-:|:-:|:-:|
| `generateSignature`, `getRsaPublicKey`, `getCertificate` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `decryptData` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `internalAuthenticate` | ✅ | — | — | ✅ | ✅ |
| `getPinRetryCounter` | ✅ | — | — | ✅ | ✅ |
| `signPdf` | ✅ | ✅ | ✅ | ✅ (cần PoDoFo) | ✅ (cần PoDoFo) |
| `signXml` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `CardPrompt.events` (lời nhắc chạm thẻ) | ✅ | (sheet hệ thống) | — | — | — |
| `CardReaderState` | ✅ | `attached` | — | `attached` | `attached` |
| USB token qua PKCS#11 (`pkcs11*`, `signPdfWithPkcs11`, `signXmlWithPkcs11`, `Pkcs11Session`) | — | — | — | ✅ | — |
| USB token vân tay S-USB Pro (`FingerprintToken`, `signPdfWithFingerprint`, `signXmlWithFingerprint`) | ✅ | ✅ (iOS 16+) | ✅ | ✅ | ✅ |
| Ký hậu lượng tử ML-DSA S-USB Pro (`signPdfHybridMlDsa`, `signPdfWithMlDsa`, `PqcCard`), cắm USB | ✅ | ✅ (iOS 16+) | ✅ | ✅ | ✅ |
| `OpenPgpCard` (RSA + ECC, wrap/unwrap) | ✅ | ✅ | ✅ | ✅ | ✅ |

"—" nghĩa là chưa hỗ trợ: hàm trả `CardStatus.operationNotSupported`, không bao giờ giả vờ thành công.

### Ghi chú

* **`signPdf`**: thẻ ký hash của *signed attributes* trong CMS (`adbe.pkcs7.detached`, SHA-256), PDF được ghi bằng cập nhật tăng dần nên các chữ ký có sẵn vẫn hợp lệ. Tham số `pdfHashBytes` không còn được dùng. Trên iOS/macOS phần PDF chạy bằng Dart (iOS: một lần chạm thẻ); không hỗ trợ PDF đã mã hoá.
* **`signXml`**: chỉ hỗ trợ RSA-SHA256, chữ ký enveloped, tham chiếu `""` hoặc `"#id"`. `XmlSignatureConfig.xpath` là đường dẫn tuyệt đối đơn giản tới phần tử chứa chữ ký (ví dụ `/HDon/DSCKS/NBan`); mặc định là phần tử gốc.
* **Linux**: cần `libpcsclite-dev` và dịch vụ `pcscd`; muốn ký PDF thì cài thêm `libpodofo-dev` (PoDoFo ≥ 0.10).
* **Android**: log gỡ lỗi chỉ bật khi ứng dụng là bản debuggable và không bao giờ ghi PIN hay dữ liệu đã giải mã.
* **Giấy phép**: trên Android, plugin dùng iText 7 (AGPL). Ứng dụng phân phối kèm plugin phải tuân thủ AGPL hoặc mua giấy phép thương mại iText.

## 📱 Ký PDF bằng chữ ký từ dịch vụ ngoài (SIM-PKI / MSSP)

Plugin không gọi MSSP. Project gọi API ký số (ví dụ `MSS_Signature` của MSSP Ban Cơ yếu) tự lo việc đó; plugin chỉ chuẩn bị PDF và ghép chữ ký trả về thành PDF đã ký.

Thêm plugin vào project khác:

```yaml
dependencies:
  nfcsigner:
    git: https://github.com/bmctechvn/nfcsigner   # hoặc  path: ../bmc_nfcsigner
```

```dart
import 'package:nfcsigner/nfcsigner.dart';

// 1. Chuẩn bị PDF, lấy dữ liệu cần ký.
final prep = await Nfcsigner.preparePdfSignature(
  pdfBytes: pdf,
  reason: 'Phê duyệt',
  signatureConfig: PdfSignatureConfig(signerName: 'Nguyễn Văn A'),
);
final prepared = prep.data!;

// 2. Gọi API ký số (ở project của bạn). DataToBeSigned = DigestInfo SHA-256,
//    MSS_Format = http://uri.etsi.org/TS102204/v1.1.2#PKCS1.
final signature   = await goiMssSignature(prepared.dataToBeSigned); // Base64Signature
final certificate = await goiMssRegistration(phone);               // X509Certificate

// 3. Ghép chữ ký vào PDF.
final signed = Nfcsigner.completePdfSignature(
  prepared: prepared,
  signature: signature,       // byte thô hoặc base64
  certificate: certificate,   // DER, base64 (kể cả 2 lớp) hoặc PEM
);
if (signed.isSuccess) File('signed.pdf').writeAsBytesSync(signed.data!);
```

* Nếu bước 2 diễn ra ở nơi khác hoặc phải chờ lâu, lưu `prepared.toJson()` và khôi phục bằng `PdfPreparedSignature.fromJson(...)`.
* `prepared.hash` là SHA-256 thô (32 byte) cho dịch vụ ký chỉ nhận hash.
* Chữ ký được kiểm tra với certificate trước khi ghi; sai dữ liệu hoặc sai certificate trả lỗi thay vì tạo PDF hỏng.

## 🔑 Ký bằng USB token qua PKCS#11 (Windows)

Các hàm ở trên gửi APDU trực tiếp tới applet trên thẻ nên chỉ dùng được với thẻ BMC/OpenPGP. Token của các CA (VNPT-CA, Viettel-CA, FPT-CA, BKAV-CA…) chỉ cho truy cập qua thư viện PKCS#11 (file `.dll`) mà nhà sản xuất cài kèm driver. Nhóm hàm `pkcs11*` / `...WithPkcs11` nạp thư viện đó và ký qua `C_Sign` (`CKM_RSA_PKCS` hoặc `CKM_ECDSA` tuỳ loại khóa).

**Hướng dẫn tích hợp đầy đủ cho ứng dụng đang dùng nhánh APDU: [docs/PKCS11_INTEGRATION.md](docs/PKCS11_INTEGRATION.md).**

```dart
// Đường dẫn .dll PKCS#11 của token: xem thư mục cài driver hoặc tài liệu của nhà cung cấp.
const module = r'C:\Windows\System32\<thu_vien_pkcs11_cua_token>.dll';

// 1. Liệt kê chứng thư trên các token đang cắm (không cần PIN).
final list = await Nfcsigner.pkcs11ListCertificates(modulePath: module);
if (!list.isSuccess) return print(list.message);
for (final c in list.data!) {
  print('${c.subjectCommonName} — ${c.issuerCommonName}, hết hạn ${c.notAfter}');
}
final cert = list.data!.firstWhere((c) => c.isValidNow);

// 2. Ký PDF (phần PDF chạy bằng Dart, token chỉ ký DigestInfo SHA-256).
final signed = await Nfcsigner.signPdfWithPkcs11(
  pdfBytes: pdf,
  certificate: cert,
  pin: pin,
  reason: 'Phê duyệt',
  signatureConfig: PdfSignatureConfig(signerName: cert.subjectCommonName),
);

// Hoặc ký XML / ký DigestInfo tuỳ ý:
await Nfcsigner.signXmlWithPkcs11(xmlContent: xml, certificate: cert, pin: pin);
await Nfcsigner.pkcs11Sign(certificate: cert, pin: pin, dataToSign: digestInfo);
```

* Thư viện `.dll` phải là bản **64-bit** (cùng kiến trúc với ứng dụng Flutter). Nạp sai kiến trúc trả `invalidParameters` kèm thông báo rõ.
* Token được tìm lại theo số serial nên rút/cắm lại giữa hai bước vẫn ký đúng token; khóa được chọn theo `CKA_ID` của chứng thư.
* Sai PIN trả `CardStatus.authError`, thông báo kèm số lần thử còn lại nếu driver cho biết. Token có bàn phím/hộp thoại PIN riêng (`cert.protectedAuthPath`) có thể truyền `pin: ''`.
* Khóa RSA và EC (P-256, P-384), SHA-256. Có thêm `pkcs11GetTokenInfo` (tình trạng PIN), `pkcs11Decrypt`, phiên ký nhiều tài liệu với một lần PIN (`pkcs11OpenSession` / `pkcs11RunInSession`).
* Thư viện được giữ nạp suốt vòng đời ứng dụng; mọi thao tác PKCS#11 chạy tuần tự trên luồng nền.

## 👆 Ký bằng USB token vân tay (S-USB Pro)

S-USB Pro có thêm applet BMC có vân tay (`F0424D435047`) bên cạnh applet OpenPGP thường. Ký PDF/XML bằng một lần chạm cảm biến thay cho PIN, và quản lý vân tay ngay trong ứng dụng. Hướng dẫn đầy đủ: [`docs/FINGERPRINT_INTEGRATION.md`](docs/FINGERPRINT_INTEGRATION.md).

```dart
// Ký một tài liệu
final r = await Nfcsigner.signPdfWithFingerprint(
  pdfBytes: pdf,
  signatureConfig: PdfSignatureConfig(signerName: 'Nguyễn Văn A'),
  onFingerprint: (p) => showBanner(p.message), // "Chạm ngón tay lên cảm biến để ký"
);
if (r.fingerprintFailure == FingerprintFailure.notEnrolled) { /* mời đăng ký */ }

// Quản lý + ký nhiều tài liệu trong một kết nối
final token = (await FingerprintToken.open(onFingerprint: onPrompt)).data!;
try {
  if (!token.status.isEnrolled) await token.enroll(pin: pin);            // 4 lần chạm + xác nhận
  await token.setPolicy(adminPin: admin, mode: FingerprintMode.pinOrFinger); // quản trị
  final signed = await token.signPdf(pdfBytes: pdf);                     // vân tay
  final byPin = await token.signPdf(pdfBytes: pdf, pin: pin);            // đường lui bằng PIN
} finally {
  await token.close();
}
```

* Quản lý: `status` / `readStatus()`, `enroll`, `deleteFingerprint` (PIN người dùng); `setPolicy` (`pinOnly` / `pinOrFinger` / `fingerOnly`, số lần thử, mở khoá vân tay), `deleteAllFingerprints`, `pairWithDevice` (PIN quản trị).
* Lỗi vân tay ở `ServiceResult.fingerprintFailure` (`notEnrolled`, `noMatch`, `blocked`, `notPaired`, `noSensor`, `sensorError`) và `ServiceResult.retriesLeft`.
* Vân tay chỉ dùng được khi cắm S-USB qua USB (cảm biến nằm trên S-USB); qua NFC hãy truyền `pin:`.
* iOS: thêm `F0424D435047` vào `com.apple.developer.nfc.readersession.iso7816.select-identifiers`. macOS/iOS USB: entitlement `com.apple.security.smartcard`. Linux: `pcscd`.

## 🛡 Ký PDF hậu lượng tử ML-DSA (S-USB Pro)

Firmware S-USB Pro có thêm khoá **ML-DSA** (FIPS 204). Ký lai thêm chữ ký ML-DSA vào chữ ký RSA/ECC thông thường, nên trình đọc PDF hiện nay vẫn kiểm được phần RSA/ECC. Hướng dẫn đầy đủ: [`docs/MLDSA_PDF_INTEGRATION.md`](docs/MLDSA_PDF_INTEGRATION.md).

```dart
final r = await Nfcsigner.signPdfHybridMlDsa(
  pdfBytes: pdf,
  signatureConfig: PdfSignatureConfig(signerName: 'Nguyễn Văn A'),
  onFingerprint: (p) => showBanner(p.message), // hai lần chạm; hoặc truyền pin:
);
final check = PdfSignatureVerifier.verify(r.data!).single;
print(check.hybridValid); // cả RSA/ECC và ML-DSA đều đúng
```

## 📚 API Chi tiết

### Lớp chính
* `Nfcsigner`: Lớp tĩnh chứa tất cả các phương thức.

### Các phương thức
* `Future<ServiceResult<Uint8List>> generateSignature(...)`
* `Future<ServiceResult<Uint8List>> getRsaPublicKey(...)`
* `Future<ServiceResult<Uint8List>> getCertificate(...)`
* `Future<ServiceResult<Uint8List>> internalAuthenticate(...)`
* `Future<ServiceResult<Uint8List>> decryptData(...)`
* `Future<ServiceResult<Uint8List>> signPdf(...)`
* `Future<ServiceResult<String>> signXml(...)`
* `Future<ServiceResult<Uint8List>> signPdfHybridMlDsa(...)`, `signPdfWithMlDsa(...)`, `getMlDsaStatus(...)` (S-USB Pro)
* `CardSessionApi.open(...)`, `CardSessionApi.getPinRetryCounter(...)`
* `pkcs11ListCertificates(...)`, `pkcs11GetTokenInfo(...)`, `pkcs11Sign(...)`, `pkcs11Decrypt(...)`, `signPdfWithPkcs11(...)`, `signXmlWithPkcs11(...)`, `pkcs11OpenSession(...)`, `pkcs11RunInSession(...)` (Windows)

### Các `enum` và `Model`
* `KeyRole`: `sig`, `dec`, `aut`, `sm`.
* `CardStatus`: `ok`, `communicationError`, `authError`, và nhiều trạng thái lỗi chi tiết khác.
* `Pkcs11Certificate`: chứng thư trên USB token (token, slot, `CKA_ID`, DER, chủ thể, bên cấp, hạn dùng, `publicKey`).
* `Pkcs11TokenInfo` / `Pkcs11PinStatus`: thông tin token và tình trạng PIN. `Pkcs11Session`: phiên đăng nhập token.
* `PublicKeyInfo`, `SignatureVerifier`, `EcdsaSignature`: đọc khóa công khai, kiểm tra chữ ký RSA/ECDSA, đổi định dạng chữ ký ECDSA.
* `ServiceResult<T>`: Lớp chứa kết quả trả về, bao gồm `data`, `status`, `message`, `sw1`, `sw2`.

## 🐛 Báo lỗi và Đóng góp

Vui lòng tạo một issue trên kho [GitHub repository](https://github.com/bmctechvn/nfcsigner/issues) để báo lỗi hoặc đề xuất tính năng mới.# bmc_nfcsigner
# bmc_nfcsigner
