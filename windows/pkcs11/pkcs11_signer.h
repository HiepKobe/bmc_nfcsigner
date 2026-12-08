// Ký số / giải mã qua thư viện PKCS#11 (.dll) của nhà sản xuất USB token.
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

// Thông tin token (CK_TOKEN_INFO) và tình trạng PIN.
struct TokenInfo {
  unsigned long slot_id = 0;
  std::string label;
  std::string serial;
  std::string manufacturer;
  std::string model;
  bool login_required = false;
  // Token có bàn phím/hộp thoại nhập PIN riêng: không cần truyền PIN.
  bool protected_auth_path = false;
  bool pin_count_low = false;   // đã nhập sai ít nhất một lần
  bool pin_final_try = false;   // còn đúng một lần thử
  bool pin_locked = false;      // PIN đã bị khóa
  bool pin_to_be_changed = false;
  unsigned long min_pin_len = 0;
  unsigned long max_pin_len = 0;
};

// Một chứng thư X.509 tìm thấy trên token.
struct CertificateInfo {
  TokenInfo token;
  std::string label;            // CKA_LABEL
  std::vector<uint8_t> id;      // CKA_ID, dùng để tìm khóa bí mật tương ứng
  std::vector<uint8_t> der;     // CKA_VALUE
};

// Chỉ định token.
struct TokenRef {
  std::string module_path;
  // Ưu tiên tìm token theo số serial (slot ID có thể đổi khi rút/cắm lại);
  // nếu serial rỗng thì dùng slot_id; nếu cả hai đều trống thì máy phải chỉ
  // có đúng một token.
  std::string token_serial;
  unsigned long slot_id = 0;
  bool has_slot_id = false;
};

enum class Mechanism {
  kRsaPkcs,  // CKM_RSA_PKCS: dữ liệu là DigestInfo, token thêm padding
  kEcdsa,    // CKM_ECDSA: dữ liệu là hash thô, chữ ký trả về là r||s
};

// Một thao tác với khóa bí mật.
struct KeyOperation {
  // CKA_ID của khóa. Rỗng: chỉ hợp lệ khi token có đúng một khóa bí mật.
  std::vector<uint8_t> key_id;
  Mechanism mechanism = Mechanism::kRsaPkcs;
  std::vector<uint8_t> data;
};

struct SignResult {
  std::vector<uint8_t> signature;
  // Chứng thư có cùng CKA_ID với khóa; rỗng nếu token không lưu chứng thư.
  std::vector<uint8_t> certificate;
};

// Trả về [s] nếu là UTF-8 hợp lệ; nếu không, coi [s] là bảng mã ANSI của
// máy (Windows: CP_ACP, ví dụ CP1258; nơi khác: Latin-1) và chuyển sang
// UTF-8. Mọi chuỗi gửi qua kênh Flutter phải đi qua hàm này: StandardMethodCodec
// giải mã chuỗi bằng UTF-8 chặt, một byte sai là mất cả phản hồi.
std::string EnsureUtf8(const std::string &s);

// Liệt kê các chứng thư X.509 trên mọi token đang cắm. Không cần PIN.
std::vector<CertificateInfo> ListCertificates(const std::string &module_path);

// Đọc thông tin và tình trạng PIN của token. Không cần PIN.
TokenInfo GetTokenInfo(const TokenRef &token);

// Đăng nhập (PIN UTF-8; rỗng và token có PIN pad: nhập trên thiết bị), ký,
// rồi đăng xuất.
SignResult Sign(const TokenRef &token, const std::string &pin,
                const KeyOperation &op);

// Đăng nhập, giải mã RSA PKCS#1 v1.5 (CKM_RSA_PKCS), rồi đăng xuất.
std::vector<uint8_t> Decrypt(const TokenRef &token, const std::string &pin,
                             const KeyOperation &op);

// Phiên dài: đăng nhập một lần, ký/giải mã nhiều lần, rồi CloseSession.
// Mỗi token chỉ có một phiên mở; khi phiên đang mở, các thao tác một lần
// (Sign/Decrypt) trên token đó bị từ chối để PIN luôn được kiểm tra.
int64_t OpenSession(const TokenRef &token, const std::string &pin);
SignResult SessionSign(int64_t session_id, const KeyOperation &op);
std::vector<uint8_t> SessionDecrypt(int64_t session_id,
                                    const KeyOperation &op);
// Đóng phiên (đăng xuất). Đóng phiên không tồn tại không phải là lỗi.
void CloseSession(int64_t session_id);

}  // namespace pkcs11
}  // namespace nfcsigner

#endif  // NFCSIGNER_PKCS11_SIGNER_H_
