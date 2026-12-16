## Chưa phát hành

### Thêm mới
* Đăng ký vân tay hỏng: `PgpCardException.enrollStop` và `ServiceResult.enrollStop` (`FingerprintEnrollStop`) cho biết dừng ở bước nào, mẫu thứ mấy và mã lỗi cảm biến (ML-DSA). Câu thông báo giữ nguyên.

## 2.1.4

### Sửa lỗi
* iOS/macOS: đọc được khoá công khai, chứng thư và ký bằng khoá ML-DSA của S-USB Pro qua USB. Applet ML-DSA trả khối 257 byte dữ liệu kèm `61xx`, vừa đầy một đoạn tunnel (259 byte); lớp native tưởng phản hồi còn dở, đọc tiếp và dán cả `61xx` vào dữ liệu. Nay đoạn đầy kết thúc bằng `61xx` hoặc `9000` được coi là phản hồi trọn vẹn.

## 2.1.3

### Sửa lỗi
* Android 14+ (`targetSdk` ≥ 34): không xin được quyền đầu đọc USB (`IllegalArgumentException` về `FLAG_MUTABLE` và Intent ngầm định), nên không đọc chứng thư, không ký được khi ứng dụng chưa có quyền với thiết bị.
* Android: lỗi khi bắt đầu thao tác thẻ, hoặc Activity bị huỷ trong lúc chờ cấp quyền USB, không còn làm mọi lệnh sau đó báo `BUSY` cho tới khi khởi động lại ứng dụng.

## 2.1.2

### Sửa lỗi
* `OpenPgpCard.readPinStatus()` / `FingerprintToken.readPinStatus()`: không còn báo lỗi "Giá trị TLV vượt quá dữ liệu" khi thẻ trả DO C4 dạng thô (không kèm tag). Xem `docs/PIN_STATUS_FIX_2.1.2.md`.

### Thay đổi
* Sai PIN của applet ML-DSA báo "Xác thực PIN ML-DSA: …" (trước đây "Xác thực PIN: …", trùng với PIN của thẻ).

## 2.1.1

### Bảo mật
* Android: log gỡ lỗi chỉ bật ở bản debuggable, ghi vào bộ nhớ riêng của app thay vì bộ nhớ ngoài; APDU được che (không còn ghi PIN, không ghi dữ liệu phản hồi). iOS/macOS: che APDU trong log DEBUG.
* Android: khi khởi động, xoá file `ccid_debug.log` do bản cũ để lại trong bộ nhớ ngoài (có thể chứa PIN dạng rõ, kể cả ở bản release). Người từng dùng bản cũ nên đổi PIN.
* Windows: reset thẻ sau mỗi thao tác để xoá trạng thái PIN đã xác thực (trước đây tiến trình khác có thể ký / giải mã mà không cần PIN); các thao tác thẻ chạy lần lượt.

### Sửa lỗi
* PKCS#11 (Windows): lỗi do driver token báo bằng bảng mã ANSI (ví dụ CP1258) làm kênh Flutter không giải mã được, khiến ứng dụng chỉ nhận `invalidParameters` / "Missing extension byte". Nay:
  * mọi thông báo lỗi gửi về Dart (cả nhánh APDU và PoDoFo) được chuyển sang UTF-8;
  * ngoại lệ C++ từ driver được báo là `unknownError` "Driver token báo lỗi khi <thao tác>: … [loại ngoại lệ]";
  * nhãn token và chứng thư đọc từ token được chuyển sang UTF-8;
  * phía Dart, phản hồi native không giải mã được trả `unknownError` thay vì `invalidParameters`.
* `signXml`: viết lại theo đúng XML-DSig — C14N thật (inclusive và exclusive), DigestValue tính trên tài liệu, thẻ ký `SignedInfo` đã chuẩn hoá; sửa lỗi băm hai lần và lỗi tráo chữ ký với certificate. Thêm phụ thuộc `xml`.
* `signPdf` (Android, Linux): ký đúng hash của signed attributes trong CMS thay cho hash do phía gọi truyền vào — chữ ký PDF trước đây không verify được. `pdfHashBytes` chuyển thành tuỳ chọn và bị bỏ qua.
* `signPdf` (iOS): bản cũ chỉ vẽ hình chữ ký, không nhúng chữ ký số. Nay ký thật: PDF được cập nhật tăng dần và CMS được dựng bằng Dart, thẻ ký và trả certificate trong một lần chạm.
* `signPdf` (Dart): bản native không có thư viện PDF giờ trả lỗi thay vì trả PDF gốc như đã ký.
* Windows: bỏ tên người ký/email mặc định "BMC T&S JSC"; không còn dùng `pdfHashBytes`.
* Android: lệnh không phải thao tác thẻ (`isCardReaderAttached`, `cancelNfcWait`, `openSession`…) không còn bật đầu đọc NFC chờ chạm thẻ; từ chối lệnh thẻ chồng nhau (`BUSY`) thay vì làm treo Future trước đó; huỷ chờ thẻ hoạt động; báo lỗi khi NFC tắt.
* Linux: viết lại plugin theo API Flutter Linux (bản cũ không build được), sửa CMake.
* Gỡ khai báo nền tảng web (không có triển khai).
* Nền tảng chưa hỗ trợ một hàm trả `CardStatus.operationNotSupported` thay vì `unknownError`.

### Tính năng
* **Ký PDF hậu lượng tử ML-DSA (FIPS 204) bằng S-USB Pro** — mang từ `nfcsigner` 3.5.1:
  * Hàm một lần, trả `ServiceResult`: `Nfcsigner.signPdfHybridMlDsa` (ký lai RSA/ECC + ML-DSA), `Nfcsigner.signPdfWithMlDsa` (thuần ML-DSA, RFC 9882), `Nfcsigner.getMlDsaStatus`. Có hình hiển thị qua `PdfSignatureConfig` (bản gốc chưa có); `mlDsaPin` cho trường hợp hai applet khác PIN.
  * `PdfSignatureVerifier`: kiểm chữ ký PDF (RSA, ECDSA, ML-DSA, lai), phát hiện phần ML-DSA bị gỡ.
  * `PqcCard`: ký dữ liệu bất kỳ, PIN, vân tay, chứng thư của applet ML-DSA. `MlDsa.verify`, `MlDsaPublicKey`, `PdfSigner`, `X509Certificate` (RSA, EC, ML-DSA).
  * Định dạng chữ ký không đổi so với `nfcsigner`: file ký ở bản này kiểm được ở bản kia và ngược lại.
  * Hướng dẫn: `docs/MLDSA_PDF_INTEGRATION.md`. Example: biểu tượng ổ khoá trên thanh tiêu đề.
* **USB token vân tay (S-USB Pro, applet BMC `F0424D435047`)** — mang từ `nfcsigner` 3.1:
  * `FingerprintToken` (trả `ServiceResult`): trạng thái vân tay, đăng ký / xoá vân tay (PIN người dùng), chính sách mở khoá `pinOnly` / `pinOrFinger` / `fingerOnly`, xoá mọi vân tay, ghép cặp với S-USB (PIN quản trị); ký DigestInfo / PDF / XML bằng vân tay, hoặc bằng PIN khi vân tay bị khoá / không có cảm biến. Lời nhắc chạm cảm biến qua `onFingerprint`.
  * Hàm một lần: `Nfcsigner.getFingerprintStatus`, `fingerprintSign`, `signPdfWithFingerprint`, `signXmlWithFingerprint`.
  * `ServiceResult.fingerprintFailure` (`notEnrolled`, `noMatch`, `blocked`, `notPaired`, `noSensor`, `sensorError`) và `ServiceResult.retriesLeft`.
  * API OpenPGP bên dưới: `OpenPgpCard` (RSA + ECC, ký / wrap / unwrap / xác thực, chứng thư, đổi PIN, `…WithFingerprint`), `KeyWrap`, `CardPublicKey`. Transport: PC/SC qua `dart:ffi` (Windows, Linux), `transportOpen/Transmit/Close` native (Android USB/NFC, iOS USB/NFC, macOS CryptoTokenKit).
  * `CardStatus.integrityError`, `CardStatus.userCanceled`. Phụ thuộc mới: `ffi`, `pointycastle`.
  * Hướng dẫn: `docs/FINGERPRINT_INTEGRATION.md`. Example: biểu tượng vân tay trên thanh tiêu đề.
* Windows: ký bằng mọi USB token có driver PKCS#11 (VNPT-CA, Viettel-CA…): `Nfcsigner.pkcs11ListCertificates`, `pkcs11Sign`, `signPdfWithPkcs11`, `signXmlWithPkcs11`, model `Pkcs11Certificate`.
* PKCS#11 (Windows): `pkcs11GetTokenInfo` (tình trạng PIN), `pkcs11Decrypt`, phiên đăng nhập một lần `pkcs11OpenSession` / `pkcs11RunInSession` / `Pkcs11Session` (tự đóng khi rảnh), khóa EC P-256/P-384 (CKM_ECDSA), `Pkcs11Certificate.publicKey`. Hướng dẫn tích hợp: `docs/PKCS11_INTEGRATION.md`.
* Ký PDF (Dart, kể cả `completePdfSignature` cho MSSP) và ký XML hỗ trợ chứng thư EC: CMS `ecdsa-with-SHA256`, XML-DSig `ecdsa-sha256`. Thêm `PublicKeyInfo`, `SignatureVerifier`, `EcdsaSignature`.
* Ký PDF bằng chữ ký từ dịch vụ ngoài (SIM-PKI/MSSP…): `Nfcsigner.preparePdfSignature` trả DigestInfo cần ký, `Nfcsigner.completePdfSignature` ghép chữ ký + certificate vào PDF. `PdfPreparedSignature` lưu/khôi phục được bằng JSON.
* Chữ ký (thẻ hoặc dịch vụ ngoài) được kiểm tra bằng khoá công khai trong certificate trước khi ghi vào PDF.
* Android: `internalAuthenticate`, `getPinRetryCounter`, `isCardReaderAttached`, sự kiện `CardPrompt.events` và `CardReaderState.changes`.
* Windows, Linux: `internalAuthenticate`. iOS: nhận `cancelNfcWait`.
* macOS: `signPdf` (dùng chung bộ ký PDF bằng Dart).

## 2.0.2
* XML Android bugs fixed
* PDF, XML on iOS fixed
## 2.0.1
* Optimize
## 1.0.3
* Add Signature Image Size Settings
## 1.0.2

* Add PDF Signing Features
## 1.0.1

* Initial release of the nfcsigner plugin.
* Added features:
    * Generate digital signature.
    * Get RSA public key.
    * Get cardholder certificate.
* Support for Android and iOS.
