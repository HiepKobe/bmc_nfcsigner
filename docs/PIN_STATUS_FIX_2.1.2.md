# `nfcsigner` 2.1.2: sửa lỗi `readPinStatus()` và câu báo sai PIN ML-DSA

Trả lời báo cáo `nfcsigner-loi-readPinStatus.md` của `viva_v2`.

| | |
|---|---|
| Lỗi có ở | 2.1.1 (commit `cde9d00`), mọi nền tảng |
| Sửa ở | 2.1.2 |
| Ứng dụng phải sửa code | Không. Chỉ cần cập nhật plugin |
| Đã kiểm | Thẻ giả lập trong bộ test. **Chưa kiểm trên S-USB Pro thật** |

## 1. Đã sửa gì

### `readPinStatus()` không còn báo lỗi

Khi được hỏi số lượt PIN (`GET DATA 00C4`), thẻ có thể trả lời theo hai dạng:

| Dạng | Dữ liệu | 2.1.1 | 2.1.2 |
|---|---|---|---|
| Thô | `00 7F 7F 7F 03 00 03` | Lỗi | Đọc được |
| Có tag | `C4 07 00 7F 7F 7F 03 00 03` | Đọc được | Đọc được |

Bản cũ luôn phân tích dữ liệu như có tag, nên dạng thô bị hiểu sai và ném
`FormatException: Giá trị TLV vượt quá dữ liệu`. Bản mới chỉ bóc tag khi byte đầu là `C4`. Hai dạng không thể
nhầm nhau, vì byte đầu của dạng thô chỉ là `00` hoặc `01`.

Hàm được sửa: `OpenPgpCard.readPinStatus()`, và `FingerprintToken.readPinStatus()` (gọi hàm trên).
`PqcCard.readPinStatus()` và `CardSessionApi.getPinRetryCounter()` không có lỗi này: chúng đọc được dạng thô từ trước.

### Sai PIN ML-DSA có câu báo riêng

Theo đề nghị ở mục 7 của báo cáo. Khi ký lai (`signPdfHybridMlDsa`), `message` giờ cho biết PIN nào sai:

| PIN sai | 2.1.1 | 2.1.2 |
|---|---|---|
| PIN thẻ (`pin`) | `Xác thực PIN: sai PIN, còn 2 lần thử` | Không đổi |
| PIN ML-DSA (`mlDsaPin`) | `Xác thực PIN: sai PIN, còn 2 lần thử` | `Xác thực PIN ML-DSA: sai PIN, còn 2 lần thử` |

PIN quản trị của applet ML-DSA cũng đổi tương tự: `Xác thực PIN quản trị ML-DSA: …`.
`status`, `retriesLeft`, `sw1`, `sw2` giữ nguyên.

## 2. Cập nhật

`pubspec.yaml` đang trỏ nhánh `main` thì không phải sửa, chỉ cần chạy:

```bash
flutter pub upgrade nfcsigner
```

Kiểm tra `pubspec.lock`: mục `nfcsigner` phải là `version: "2.1.2"`. Nếu vẫn là `2.1.1` thì bản sửa chưa được đẩy
lên `main`.

## 3. Sử dụng

### Đọc số lượt PIN còn lại

Không cần PIN, không tốn lượt thử.

```dart
final r = await FingerprintToken.run((t) => t.readPinStatus());
if (r.isSuccess) {
  final left = r.data!.userRetries;       // PIN người dùng
  final adminLeft = r.data!.adminRetries; // PIN quản trị
  if (left == 0) {
    // PIN đã khoá: không hỏi PIN nữa
  } else if (left == 1) {
    // Cảnh báo: sai lần này là khoá
  }
} else {
  // Không đọc được: r.status, r.message
}
```

| Trường của `PinStatus` | Ý nghĩa |
|---|---|
| `userRetries` | Số lượt PIN người dùng còn lại; `0` là đã khoá |
| `adminRetries` | Số lượt PIN quản trị còn lại |
| `resetCodeRetries` | Số lượt mã reset còn lại; thường là `0` khi chưa đặt mã |
| `singleUseForSigning` | `true`: mỗi lần nhập PIN chỉ ký được một chữ ký |

### Đang giữ kết nối `OpenPgpCard`

```dart
card.info.pinStatus;        // đọc lúc kết nối, không tự cập nhật
await card.readPinStatus(); // đọc lại từ thẻ, dùng sau khi vừa nhập PIN
```

### Số lượt của PIN ML-DSA

PIN ML-DSA tách riêng với PIN thẻ, nên đọc bằng hàm khác:

```dart
final r = await Nfcsigner.getMlDsaStatus();
if (r.isSuccess) print(r.data!.pinTriesLeft);
```

### Báo lỗi sai PIN khi ký lai

```dart
if (r.status == CardStatus.authError && r.fingerprintFailure == null) {
  showError(r.message); // đã nói rõ PIN nào sai và còn mấy lượt
}
```

`message` dùng để hiển thị hoặc ghi log; nội dung có thể đổi ở bản sau, nên đừng so chuỗi để rẽ nhánh. Khi cần biết
chắc PIN nào sai trong code, tiếp tục so số lượt trước và sau khi ký.

## 4. Ảnh hưởng tới `viva_v2`

| Chỗ dùng | Sau khi cập nhật |
|---|---|
| `fingerprint_token_screen.dart` | Hiện được số lượt PIN, cảnh báo và chặn khi PIN đã khoá. Không phải sửa |
| `ml_dsa_sign_service.dart`, `_readCardKey` | Giữ `card.info.pinStatus` được, vì vừa kết nối xong. Chỉ nên bỏ ghi chú "`readPinStatus()` ném lỗi" |
| `ml_dsa_sign_sheet.dart`, `_failureText` | Giữ cách so số lượt; vẫn đúng |

## 5. Kiểm thử

- `test/pin_status_raw_c4_test.dart` (7 test, lấy từ báo cáo): trước khi sửa hỏng 4, sau khi sửa qua cả 7.
- `test/mldsa_pdf_api_test.dart`: thêm kiểm câu báo khi sai từng PIN.
- Toàn bộ: 215 qua, 3 bỏ qua (cần thiết bị thật).

Cần thử trên S-USB Pro thật: mở màn quản lý vân tay, xem số lượt PIN có hiện đúng; nhập sai PIN một lần, số lượt phải
giảm 1; nhập đúng, số lượt phải về mức tối đa.
