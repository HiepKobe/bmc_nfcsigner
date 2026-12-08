# Tích hợp ký số bằng USB token qua PKCS#11 (Windows)

Tài liệu cho ứng dụng **đang dùng nhánh APDU** của `nfcsigner` (`generateSignature`, `signPdf`, `signXml`, `getCertificate`, `decryptData`, `CardSessionApi`…) và muốn hỗ trợ thêm **USB token của các CA** (VNPT-CA, Viettel-CA, FPT-CA, BKAV-CA…) trên Windows.

Nhánh APDU giữ nguyên, không cần sửa code cũ. PKCS#11 là một nhóm hàm mới dùng song song.

---

## 1. Khi nào dùng nhánh nào

| | Nhánh APDU (hiện tại) | Nhánh PKCS#11 (mới) |
|---|---|---|
| Thiết bị | Thẻ/token có applet BMC (chuẩn OpenPGP Card) | Mọi USB token có driver PKCS#11 của nhà sản xuất |
| Cách nói chuyện với thiết bị | Plugin gửi lệnh APDU qua PC/SC | Plugin nạp file `.dll` PKCS#11 của nhà sản xuất; driver lo phần thiết bị |
| Chọn khóa | `appletID` + `keyIndex` / `KeyRole` | Chọn **chứng thư** trong danh sách trên token |
| Nền tảng | Android, iOS, macOS, Windows, Linux | **Chỉ Windows** (nền tảng khác trả `operationNotSupported`) |
| Loại khóa | RSA | RSA, EC (P-256, P-384) |

Token CA **không** dùng được với nhánh APDU (applet khác, thường có kênh lệnh mã hoá). Thẻ BMC thì tiếp tục dùng nhánh APDU.

---

## 2. Yêu cầu

1. **Windows 64-bit**, ứng dụng Flutter build cho Windows (x64).
2. **Driver của token đã cài** (bộ cài của CA/nhà sản xuất token).
3. **Đường dẫn file `.dll` PKCS#11** của token. Cách tìm:
   * Xem tài liệu của CA, hoặc thư mục cài driver trong `C:\Program Files\...` / `C:\Windows\System32\`.
   * File thường có `pkcs11`, `p11` hoặc `csp11` trong tên.
   * Phải là bản **64-bit**. Nạp bản 32-bit sẽ báo lỗi `invalidParameters` kèm thông báo "không cùng kiến trúc".
4. Không cần thêm thư viện nào vào `pubspec.yaml`: chỉ cần cập nhật `nfcsigner` lên bản có PKCS#11.

Gợi ý: cho người dùng chọn file `.dll` một lần (hoặc cấu hình sẵn theo CA), lưu lại đường dẫn.

---

## 3. Đối chiếu API

| Việc cần làm | Nhánh APDU | Nhánh PKCS#11 |
|---|---|---|
| Lấy chứng thư | `getCertificate(appletID, keyRole)` | `pkcs11ListCertificates(modulePath)` → `List<Pkcs11Certificate>`; DER ở `.certificate` |
| Lấy khóa công khai | `getRsaPublicKey(appletID, keyRole)` | `cert.publicKey` (`PublicKeyInfo`: `rsaModulus`, `rsaExponent`, `ecCurve`, `ecPoint`, `encoded` = SPKI DER) |
| Số lần thử PIN | `CardSessionApi.getPinRetryCounter` → số | `pkcs11GetTokenInfo(certificate)` → `pinStatus` (`ok`/`countLow`/`finalTry`/`locked`) |
| Ký DigestInfo | `generateSignature(appletID, pin, dataToSign, keyIndex)` | `pkcs11Sign(certificate, pin, dataToSign)` → `(signature, certificate)` |
| Ký xác thực (khóa AUT) | `internalAuthenticate` | `pkcs11Sign` với chứng thư tương ứng (token CA không chia khóa SIG/AUT) |
| Ký PDF | `signPdf(pdfBytes, appletID, pin, …)` | `signPdfWithPkcs11(pdfBytes, certificate, pin, …)` |
| Ký XML | `signXml(xmlContent, appletID, pin, …)` | `signXmlWithPkcs11(xmlContent, certificate, pin, …)` |
| Giải mã | `decryptData(appletID, pin, encryptedData)` | `pkcs11Decrypt(certificate, pin, encryptedData)` |
| Nhiều thao tác, một lần PIN | `CardSessionApi.open(appletID, pin)` | `pkcs11OpenSession(certificate, pin)` → `Pkcs11Session` / `pkcs11RunInSession` |
| Ký PDF qua dịch vụ ngoài (MSSP) | `preparePdfSignature` / `completePdfSignature` | Giữ nguyên, nay nhận cả chứng thư EC |

Mọi hàm vẫn trả `ServiceResult<T>` như cũ (`isSuccess`, `data`, `status`, `message`), nên phần xử lý kết quả và lỗi dùng lại được.

Tham số `reason`, `location`, `signatureConfig` (`PdfSignatureConfig`, `XmlSignatureConfig`) giống hệt nhánh APDU.

---

## 4. Tích hợp từng bước

```dart
import 'package:nfcsigner/nfcsigner.dart';
```

### 4.1. Liệt kê chứng thư (không cần PIN)

```dart
const modulePath = r'C:\Windows\System32\<thu_vien_pkcs11_cua_token>.dll';

final list = await Nfcsigner.pkcs11ListCertificates(modulePath: modulePath);
if (!list.isSuccess) {
  // Ví dụ: sai đường dẫn .dll, .dll 32-bit, driver lỗi
  showError(list.message);
  return;
}
if (list.data!.isEmpty) {
  showError('Không thấy chứng thư nào. Hãy cắm USB token.');
  return;
}

for (final c in list.data!) {
  print('${c.subjectCommonName}'            // Tên chủ thể (CN)
      ' | ${c.issuerCommonName}'            // CA cấp
      ' | hết hạn ${c.notAfter}'            // DateTime (UTC)
      ' | hợp lệ: ${c.isValidNow}'
      ' | token ${c.tokenLabel} #${c.tokenSerial}'
      ' | khóa ${c.keyAlgorithm.name}');
}
```

`Pkcs11Certificate` có sẵn các thông tin để hiển thị cho người dùng chọn:

| Thuộc tính | Ý nghĩa |
|---|---|
| `subjectCommonName`, `subject` | Tên chủ thể (CN) và DN đầy đủ, ví dụ `C=VN, …, CN=Nguyễn Văn A, UID=MST:0101234567` |
| `issuerCommonName` | Tên CA cấp |
| `serialNumber`, `notBefore`, `notAfter`, `isValidNow` | Số serial và thời hạn |
| `tokenLabel`, `tokenSerial`, `tokenManufacturer`, `tokenModel` | Thông tin token |
| `token` | `Pkcs11TokenInfo` tại thời điểm liệt kê |
| `keyAlgorithm`, `publicKey` | Loại khóa và khóa công khai |
| `certificate` | Chứng thư DER |

Một token có thể chứa nhiều chứng thư, kể cả chứng thư CA trung gian. Nên lọc `isValidNow` và cho người dùng chọn.

### 4.2. Kiểm tra PIN trước khi hỏi (khuyến nghị)

```dart
final info = await Nfcsigner.pkcs11GetTokenInfo(certificate: cert);
if (info.isSuccess) {
  switch (info.data!.pinStatus) {
    case Pkcs11PinStatus.locked:
      return showError('PIN đã bị khóa. Liên hệ nhà cung cấp để mở khóa.');
    case Pkcs11PinStatus.finalTry:
      showWarning('Chỉ còn 1 lần nhập PIN.');
    case Pkcs11PinStatus.countLow:
      showWarning('Đã nhập sai PIN trước đó.');
    case Pkcs11PinStatus.ok:
      break;
  }
  if (info.data!.protectedAuthPath) {
    // Token tự hiện hộp thoại / bàn phím PIN: có thể truyền pin: ''
  }
}
```

PKCS#11 **không cho biết số lần thử còn lại chính xác** như `getPinRetryCounter`, chỉ có các mức trên. Một số driver không cập nhật các cờ này.

### 4.3. Ký PDF

```dart
final signed = await Nfcsigner.signPdfWithPkcs11(
  pdfBytes: pdfBytes,
  certificate: cert,
  pin: pin,
  reason: 'Phê duyệt',
  location: 'Hà Nội',
  signatureConfig: PdfSignatureConfig(
    pageNumber: 1,
    x: 50, y: 50, width: 200, height: 70,
    signerName: cert.subjectCommonName,
  ),
);
if (signed.isSuccess) {
  await File(outPath).writeAsBytes(signed.data!);
}
```

* Chữ ký là CMS `adbe.pkcs7.detached`, SHA-256, ghi bằng cập nhật tăng dần (các chữ ký có sẵn vẫn hợp lệ).
* Chữ ký được kiểm tra với chứng thư trước khi ghi: sai thì trả lỗi, không trả PDF hỏng.
* Khác `signPdf` trên Windows (dùng PoDoFo), nhánh này xử lý PDF bằng Dart nên **không cần PoDoFo**. Không hỗ trợ PDF đã mã hoá.

### 4.4. Ký XML

```dart
final xml = await Nfcsigner.signXmlWithPkcs11(
  xmlContent: xmlString,
  certificate: cert,
  pin: pin,
  signatureConfig: const XmlSignatureConfig(xpath: '/HDon/DSCKS/NBan'),
);
```

Chứng thư EC tự dùng `SignatureMethod` `…xmldsig-more#ecdsa-sha256`, với `SignatureValue` dạng `r||s`.

### 4.5. Ký DigestInfo tùy ý

Dùng khi ứng dụng tự dựng dữ liệu ký (giống `generateSignature`):

```dart
final digestInfo = CryptoUtils.createSha256DigestInfo(data);
final r = await Nfcsigner.pkcs11Sign(certificate: cert, pin: pin, dataToSign: digestInfo);
if (r.isSuccess) {
  final signature = r.data!.signature;     // RSA: PKCS#1 v1.5; EC: r||s
  final certDer = r.data!.certificate;     // chứng thư của khóa đã ký
}
```

Với khóa EC, plugin tự lấy hash trong DigestInfo để ký (`CKM_ECDSA`). Cần dạng DER thì dùng `EcdsaSignature.rawToDer(signature)`.

### 4.6. Giải mã

```dart
final r = await Nfcsigner.pkcs11Decrypt(certificate: cert, pin: pin, encryptedData: cipher);
```

Chỉ hỗ trợ RSA PKCS#1 v1.5, giống `decryptData`.

### 4.7. Ký nhiều tài liệu với một lần nhập PIN

```dart
final r = await Nfcsigner.pkcs11RunInSession<List<Uint8List>>(
  certificate: cert,
  pin: pin,
  body: (session) async {
    final out = <Uint8List>[];
    for (final pdf in pdfs) {
      final s = await session.signPdf(pdfBytes: pdf, reason: 'Phê duyệt');
      if (!s.isSuccess) throw Exception(s.message);
      out.add(s.data!);
    }
    return out;
  },
);
```

Có thể tự quản lý phiên bằng `pkcs11OpenSession(...)`, rồi gọi `session.sign`, `signPdf`, `signXml`, `decrypt`, và cuối cùng `close()`. Quy tắc của phiên:

* **Luôn đóng phiên.** `pkcs11RunInSession` tự đóng, kể cả khi có lỗi. Phiên cũng tự đóng sau `idleTimeout` không dùng (mặc định 5 phút, giống `CardSessionApi.open`).
* **Mỗi token chỉ có một phiên mở.** Trong lúc đó, các hàm một lần (`pkcs11Sign`, `signPdfWithPkcs11`…) trên token này bị từ chối với `invalidParameters`. Lý do: token đang ở trạng thái đã đăng nhập, gọi một lần với PIN bất kỳ sẽ không được kiểm tra lại PIN.
* **Rút token thì phiên hỏng:** các lệnh trả `communicationError`. Hãy đóng phiên và mở lại.

---

## 5. Gợi ý tổ chức code phía client

Để màn hình ký dùng chung cho thẻ BMC và USB token, nên bọc hai nhánh sau một interface:

```dart
abstract class DocumentSigner {
  Future<ServiceResult<Uint8List>> signPdf(Uint8List pdf, {String reason, PdfSignatureConfig? config});
  Future<ServiceResult<String>> signXml(String xml, {XmlSignatureConfig? config});
}

class ApduSigner implements DocumentSigner {
  ApduSigner(this.appletID, this.pin);
  final String appletID, pin;

  @override
  Future<ServiceResult<Uint8List>> signPdf(Uint8List pdf, {String reason = 'Ký duyệt!', PdfSignatureConfig? config}) =>
      Nfcsigner.signPdf(pdfBytes: pdf, appletID: appletID, pin: pin, reason: reason, signatureConfig: config);

  @override
  Future<ServiceResult<String>> signXml(String xml, {XmlSignatureConfig? config}) =>
      Nfcsigner.signXml(xmlContent: xml, appletID: appletID, pin: pin, signatureConfig: config);
}

class Pkcs11Signer implements DocumentSigner {
  Pkcs11Signer(this.certificate, this.pin);
  final Pkcs11Certificate certificate;
  final String pin;

  @override
  Future<ServiceResult<Uint8List>> signPdf(Uint8List pdf, {String reason = 'Ký duyệt!', PdfSignatureConfig? config}) =>
      Nfcsigner.signPdfWithPkcs11(pdfBytes: pdf, certificate: certificate, pin: pin, reason: reason, signatureConfig: config);

  @override
  Future<ServiceResult<String>> signXml(String xml, {XmlSignatureConfig? config}) =>
      Nfcsigner.signXmlWithPkcs11(xmlContent: xml, certificate: certificate, pin: pin, signatureConfig: config);
}
```

Luồng giao diện gợi ý:

1. Người dùng chọn loại thiết bị: **Thẻ BMC** hoặc **USB token**. Chỉ hiện lựa chọn USB token khi `Platform.isWindows`.
2. Nếu chọn USB token:
   1. Nạp `modulePath` đã lưu (hoặc cho chọn file `.dll`).
   2. Gọi `pkcs11ListCertificates`, hiện danh sách chứng thư.
   3. Người dùng chọn chứng thư.
   4. Gọi `pkcs11GetTokenInfo` để cảnh báo PIN.
   5. Hỏi PIN (bỏ qua nếu `protectedAuthPath`).
3. Tạo `ApduSigner` hoặc `Pkcs11Signer`, phần còn lại của màn hình dùng chung.

**Ghi nhớ chứng thư đã chọn:** lưu `modulePath`, `tokenSerial` và `CryptoUtils.bytesToHex(cert.id)`. Lần sau gọi `pkcs11ListCertificates` rồi tìm lại chứng thư theo hai giá trị này. Không nên lưu `slotId`, vì nó có thể đổi khi rút/cắm token. Plugin tự tìm token theo serial.

---

## 6. Xử lý lỗi

Các hàm PKCS#11 dùng chung `CardStatus` với nhánh APDU:

| `status` | Khi nào | Gợi ý cho người dùng |
|---|---|---|
| `authError` | Sai PIN (thông báo có thể kèm "Chỉ còn 1 lần thử"), PIN bị khóa, PIN hết hạn, người dùng huỷ trên hộp thoại PIN | Hiện `message`; nếu khóa thì hướng dẫn mở khóa bằng phần mềm của CA |
| `communicationError` | Không thấy token, token bị rút, không tìm thấy token có serial đã chọn | "Hãy cắm USB token" rồi cho thử lại |
| `invalidParameters` | Sai đường dẫn `.dll` hoặc `.dll` 32-bit; thiếu PIN; có nhiều token mà chưa chọn; không thấy khóa ứng với chứng thư; token đang có phiên mở; phiên đã đóng; PDF không hợp lệ | Hiện `message` |
| `operationNotSupported` | Không phải Windows; loại khóa không hỗ trợ; token từ chối cơ chế ký | Hiện `message` |
| `unknownError` | Lỗi khác từ driver: mã `CKR 0x…`; hoặc driver ném ngoại lệ, khi đó `message` bắt đầu bằng "Driver token báo lỗi khi …" kèm loại ngoại lệ | Hiện `message`. Nếu đang trong phiên, đóng phiên rồi mở lại trước khi thử tiếp |

`message` đã viết bằng tiếng Việt, hiển thị thẳng cho người dùng được. Khi lỗi đến từ driver, `message` có mã `CKR 0x…`: hãy gửi kèm mã này khi báo lỗi.

---

## 7. Giới hạn hiện tại

* **Chỉ Windows.** Nền tảng khác trả `operationNotSupported`.
* **Thuật toán:** SHA-256 với RSA PKCS#1 v1.5 hoặc ECDSA P-256/P-384. Không hỗ trợ RSA-PSS, P-521, SHA-384/512.
* **Không có số lần thử PIN chính xác** (giới hạn của chuẩn PKCS#11).
* **Không đổi/mở khóa PIN:** dùng phần mềm của nhà cung cấp token.
* Thư viện `.dll` được giữ nạp suốt vòng đời ứng dụng. Các thao tác PKCS#11 chạy tuần tự trên luồng nền, không chặn giao diện.
* Chưa kiểm tra trạng thái thu hồi chứng thư (OCSP/CRL) và chưa gắn dấu thời gian (TSA) vào chữ ký PDF.

---

## 8. Kiểm thử trước khi phát hành

Phần PKCS#11 đã được kiểm thử tự động bằng module PKCS#11 giả lập (ký RSA/ECDSA thật). Chữ ký PDF RSA và EC đã được `openssl cms -verify` xác minh. **Chưa được kiểm thử với USB token thật trên Windows.** Hãy chạy danh sách sau với từng loại token mà khách hàng dùng:

| # | Bước | Kết quả mong đợi |
|---|---|---|
| 1 | `flutter build windows` | Build thành công |
| 2 | `pkcs11ListCertificates` với token đang cắm | Thấy chứng thư, tên/CA/hạn đúng |
| 3 | Rút token, liệt kê lại | Danh sách rỗng, không lỗi |
| 4 | Ký PDF với PIN đúng, mở bằng Adobe Acrobat Reader | Chữ ký hợp lệ (có thể cần tin cậy CA gốc) |
| 5 | Ký PDF lần hai lên file đã ký | Cả hai chữ ký hợp lệ |
| 6 | Ký XML, kiểm tra bằng công cụ của bên nhận (ví dụ cổng hoá đơn điện tử) | Hợp lệ |
| 7 | Nhập sai PIN một lần | `authError`; `pkcs11GetTokenInfo` → `countLow` (nếu driver hỗ trợ) |
| 8 | `pkcs11RunInSession` ký 5 PDF | Chỉ nhập PIN một lần, cả 5 hợp lệ |
| 9 | Rút token giữa phiên | `communicationError`; cắm lại thì mở phiên mới được |
| 10 | Đường dẫn `.dll` sai / bản 32-bit | `invalidParameters`, thông báo rõ |
| 11 | Cắm hai token cùng lúc, ký bằng chứng thư của token thứ hai | Ký đúng token đã chọn |

Nếu một bước lỗi, hãy gửi `status`, `message` (có `CKR 0x…`) và tên/model token (`tokenManufacturer`, `tokenModel`).
