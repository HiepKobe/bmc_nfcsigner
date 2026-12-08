// Ký số qua thư viện PKCS#11 (.dll) của nhà sản xuất USB token.
//
// Không phụ thuộc Flutter, để kiểm thử được độc lập. Mọi thao tác đều được
// tuần tự hoá bằng một mutex toàn cục: nhiều driver token không an toàn đa
// luồng.
#ifndef NFCSIGNER_PKCS11_SIGNER_H_
#define NFCSIGNER_PKCS11_SIGNER_H_

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace nfcsigner {
namespace pkcs11 {

// Lỗi PKCS#11. code() là mã lỗi gửi về Dart (AUTH_ERROR,
// COMMUNICATION_ERROR, INVALID_PARAMETERS, OPERATION_NOT_SUPPORTED,
// UNKNOWN_ERROR); rv() là mã CKR_* gốc (0 nếu lỗi không đến từ driver).
class Pkcs11Error : public std::runtime_error {
 public:
  Pkcs11Error(std::string code, const std::string &message,
              unsigned long rv = 0)
      : std::runtime_error(message), code_(std::move(code)), rv_(rv) {}
  const std::string &code() const noexcept { return code_; }
  unsigned long rv() const noexcept { return rv_; }

 private:
  std::string code_;
  unsigned long rv_;
};

// Một chứng thư X.509 tìm thấy trên token.
struct CertificateInfo {
  unsigned long slot_id = 0;
  std::string token_label;
  std::string token_serial;
  std::string token_manufacturer;
  std::string token_model;
  // Token có bàn phím/đầu đọc PIN riêng: không cần truyền PIN.
  bool protected_auth_path = false;
  std::string label;            // CKA_LABEL
  std::vector<uint8_t> id;      // CKA_ID, dùng để tìm khóa bí mật tương ứng
  std::vector<uint8_t> der;     // CKA_VALUE
};

struct SignRequest {
  std::string module_path;
  // Ưu tiên tìm token theo số serial (slot ID có thể đổi khi rút/cắm lại);
  // nếu serial rỗng thì dùng slot_id.
  std::string token_serial;
  unsigned long slot_id = 0;
  bool has_slot_id = false;
  // CKA_ID của khóa. Rỗng: chỉ hợp lệ khi token có đúng một khóa bí mật.
  std::vector<uint8_t> key_id;
  // PIN dạng UTF-8. Rỗng và token có PIN pad: nhập PIN trên thiết bị.
  std::string pin;
  // Dữ liệu ký bằng CKM_RSA_PKCS: thường là DigestInfo (DER), token tự thêm
  // padding PKCS#1 v1.5.
  std::vector<uint8_t> data;
};

struct SignResult {
  std::vector<uint8_t> signature;
  // Chứng thư có cùng CKA_ID với khóa; rỗng nếu token không lưu chứng thư.
  std::vector<uint8_t> certificate;
};

// Liệt kê các chứng thư X.509 trên mọi token đang cắm. Không cần PIN.
std::vector<CertificateInfo> ListCertificates(const std::string &module_path);

// Đăng nhập token và ký dữ liệu bằng khóa RSA (CKM_RSA_PKCS).
SignResult Sign(const SignRequest &request);

}  // namespace pkcs11
}  // namespace nfcsigner

#endif  // NFCSIGNER_PKCS11_SIGNER_H_
