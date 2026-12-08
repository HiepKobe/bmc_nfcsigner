#include "pkcs11_signer.h"

#include <cstdio>
#include <map>
#include <memory>
#include <mutex>

#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

#include "pkcs11_min.h"

namespace nfcsigner {
namespace pkcs11 {
namespace {

// Kích thước bộ đệm chữ ký: đủ cho khóa RSA 8192 bit.
constexpr CK_ULONG kMaxOutputLen = 1024;

std::mutex &GlobalMutex() {
  static std::mutex m;
  return m;
}

std::string Hex(unsigned long v) {
  char buf[32];
  std::snprintf(buf, sizeof(buf), "0x%08lX", v);
  return buf;
}

// UTF-8 hợp lệ theo RFC 3629: không có chuỗi quá dài (overlong), không có
// surrogate, không vượt U+10FFFF.
bool IsValidUtf8(const std::string &s) {
  const auto *p = reinterpret_cast<const unsigned char *>(s.data());
  const size_t n = s.size();
  size_t i = 0;
  while (i < n) {
    const unsigned char c = p[i];
    size_t extra;
    unsigned long cp;
    if (c < 0x80) {
      ++i;
      continue;
    } else if (c >= 0xC2 && c <= 0xDF) {
      extra = 1;
      cp = c & 0x1F;
    } else if (c >= 0xE0 && c <= 0xEF) {
      extra = 2;
      cp = c & 0x0F;
    } else if (c >= 0xF0 && c <= 0xF4) {
      extra = 3;
      cp = c & 0x07;
    } else {
      return false;
    }
    if (i + extra >= n) return false;
    for (size_t k = 1; k <= extra; ++k) {
      if ((p[i + k] & 0xC0) != 0x80) return false;
      cp = (cp << 6) | (p[i + k] & 0x3F);
    }
    if ((extra == 2 && cp < 0x800) || (extra == 3 && cp < 0x10000) ||
        cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
      return false;
    }
    i += extra + 1;
  }
  return true;
}

// Trường chữ cố định độ dài trong CK_TOKEN_INFO được đệm bằng dấu cách.
// Chuẩn quy định UTF-8 nhưng nhiều driver điền theo bảng mã ANSI.
template <size_t N>
std::string Trim(const CK_UTF8CHAR (&field)[N]) {
  size_t len = N;
  while (len > 0 && (field[len - 1] == ' ' || field[len - 1] == '\0')) --len;
  return EnsureUtf8(std::string(reinterpret_cast<const char *>(field), len));
}

std::string PinRetryHint(CK_FLAGS flags) {
  if (flags & CKF_USER_PIN_LOCKED) return " Mã PIN đã bị khóa.";
  if (flags & CKF_USER_PIN_FINAL_TRY) return " Chỉ còn 1 lần thử.";
  if (flags & CKF_USER_PIN_COUNT_LOW) return " Token sắp bị khóa PIN.";
  return "";
}

[[noreturn]] void Throw(CK_RV rv, const std::string &what,
                        const std::string &hint = "") {
  const std::string suffix = " (CKR " + Hex(rv) + ")";
  switch (rv) {
    case CKR_PIN_INCORRECT:
    case CKR_PIN_INVALID:
    case CKR_PIN_LEN_RANGE:
      throw Pkcs11Error("AUTH_ERROR", "Sai mã PIN." + hint, rv);
    case CKR_PIN_LOCKED:
      throw Pkcs11Error("AUTH_ERROR",
                        "Mã PIN đã bị khóa. Hãy dùng PUK hoặc phần mềm của "
                        "nhà cung cấp token để mở khóa.",
                        rv);
    case CKR_PIN_EXPIRED:
      throw Pkcs11Error("AUTH_ERROR", "Mã PIN đã hết hạn, cần đổi PIN.", rv);
    case CKR_USER_PIN_NOT_INITIALIZED:
      throw Pkcs11Error("AUTH_ERROR", "Token chưa được đặt PIN người dùng.",
                        rv);
    case CKR_CANCEL:
    case CKR_FUNCTION_CANCELED:
      throw Pkcs11Error("AUTH_ERROR", "Người dùng đã huỷ thao tác.", rv);
    case CKR_TOKEN_NOT_PRESENT:
    case CKR_DEVICE_REMOVED:
    case CKR_SLOT_ID_INVALID:
      throw Pkcs11Error("COMMUNICATION_ERROR",
                        "Không tìm thấy USB token. Hãy cắm lại token." + suffix,
                        rv);
    case CKR_DEVICE_ERROR:
    case CKR_DEVICE_MEMORY:
    case CKR_TOKEN_NOT_RECOGNIZED:
    case CKR_SESSION_CLOSED:
    case CKR_SESSION_HANDLE_INVALID:
      throw Pkcs11Error("COMMUNICATION_ERROR",
                        what + " thất bại: lỗi giao tiếp với token." + suffix,
                        rv);
    case CKR_MECHANISM_INVALID:
    case CKR_KEY_TYPE_INCONSISTENT:
    case CKR_KEY_FUNCTION_NOT_PERMITTED:
    case CKR_FUNCTION_NOT_SUPPORTED:
      throw Pkcs11Error("OPERATION_NOT_SUPPORTED",
                        what + " thất bại: token không hỗ trợ thao tác này." +
                            suffix,
                        rv);
    case CKR_DATA_LEN_RANGE:
    case CKR_ENCRYPTED_DATA_INVALID:
    case CKR_ENCRYPTED_DATA_LEN_RANGE:
    case CKR_ARGUMENTS_BAD:
      throw Pkcs11Error("INVALID_PARAMETERS",
                        what + " thất bại: dữ liệu không hợp lệ." + suffix, rv);
    default:
      throw Pkcs11Error("UNKNOWN_ERROR", what + " thất bại." + suffix, rv);
  }
}

void Check(CK_RV rv, const std::string &what) {
  if (rv != CKR_OK) Throw(rv, what);
}

// Một thư viện PKCS#11 đã nạp và C_Initialize. Được giữ tới khi tiến trình
// kết thúc: gọi C_Finalize khi luồng khác có thể vẫn dùng driver là không an
// toàn, và nạp lại driver mỗi lần ký thường rất chậm.
class Module {
 public:
  static Module &Get(const std::string &path) {
    static std::map<std::string, std::unique_ptr<Module>> cache;
    auto it = cache.find(path);
    if (it != cache.end()) return *it->second;
    std::unique_ptr<Module> m(new Module(path));
    Module &ref = *m;
    cache.emplace(path, std::move(m));
    return ref;
  }

  CK_FUNCTION_LIST *fl() const { return fl_; }

 private:
  explicit Module(const std::string &path) {
    if (path.empty()) {
      throw Pkcs11Error("INVALID_PARAMETERS",
                        "Chưa chỉ định đường dẫn thư viện PKCS#11.");
    }
    void *sym = nullptr;
#ifdef _WIN32
    int wlen = MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, nullptr, 0);
    std::wstring wpath(wlen > 0 ? wlen - 1 : 0, L'\0');
    if (wlen > 0) {
      MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, &wpath[0], wlen);
    }
    // Đường dẫn tuyệt đối: cho phép driver nạp các DLL phụ thuộc nằm cùng
    // thư mục với nó.
    const bool has_dir = path.find_first_of("\\/") != std::string::npos;
    HMODULE h = has_dir ? LoadLibraryExW(wpath.c_str(), nullptr,
                                         LOAD_WITH_ALTERED_SEARCH_PATH)
                        : LoadLibraryW(wpath.c_str());
    if (!h) {
      const DWORD err = GetLastError();
      std::string msg = "Không nạp được thư viện PKCS#11 \"" + path +
                        "\" (Windows error " + std::to_string(err) + ").";
      if (err == ERROR_BAD_EXE_FORMAT) {
        msg += " Thư viện không cùng kiến trúc với ứng dụng (cần bản 64-bit).";
      } else if (err == ERROR_MOD_NOT_FOUND) {
        msg += " Không tìm thấy file hoặc một DLL mà nó phụ thuộc.";
      }
      throw Pkcs11Error("INVALID_PARAMETERS", msg);
    }
    handle_ = h;
    sym = reinterpret_cast<void *>(GetProcAddress(h, "C_GetFunctionList"));
#else
    void *h = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!h) {
      const char *err = dlerror();
      throw Pkcs11Error("INVALID_PARAMETERS",
                        "Không nạp được thư viện PKCS#11 \"" + path +
                            "\": " + (err ? err : "unknown error"));
    }
    handle_ = h;
    sym = dlsym(h, "C_GetFunctionList");
#endif
    try {
      if (!sym) {
        throw Pkcs11Error("INVALID_PARAMETERS",
                          "\"" + path +
                              "\" không phải thư viện PKCS#11 (thiếu "
                              "C_GetFunctionList).");
      }
      auto get_list = reinterpret_cast<CK_C_GetFunctionList>(sym);
      CK_RV rv = get_list(&fl_);
      if (rv != CKR_OK || !fl_) Throw(rv, "C_GetFunctionList");

      CK_C_INITIALIZE_ARGS args = {};
      args.flags = CKF_OS_LOCKING_OK;
      rv = fl_->C_Initialize(&args);
      if (rv == CKR_CANT_LOCK) rv = fl_->C_Initialize(nullptr);
      // Đã được thành phần khác trong cùng tiến trình khởi tạo: dùng chung.
      if (rv != CKR_OK && rv != CKR_CRYPTOKI_ALREADY_INITIALIZED) {
        Throw(rv, "Khởi tạo thư viện PKCS#11");
      }
    } catch (...) {
      Unload();
      throw;
    }
  }

  void Unload() {
#ifdef _WIN32
    if (handle_) FreeLibrary(static_cast<HMODULE>(handle_));
#else
    if (handle_) dlclose(handle_);
#endif
    handle_ = nullptr;
    fl_ = nullptr;
  }

  void *handle_ = nullptr;
  CK_FUNCTION_LIST *fl_ = nullptr;
};

// Phiên PKCS#11 dùng cho một thao tác: đăng xuất (nếu chính nó đăng nhập) và
// đóng khi ra khỏi phạm vi.
class ScopedSession {
 public:
  ScopedSession(CK_FUNCTION_LIST *fl, CK_SLOT_ID slot) : fl_(fl) {
    Check(fl_->C_OpenSession(slot, CKF_SERIAL_SESSION, nullptr, nullptr, &h_),
          "Mở phiên làm việc với token");
  }
  ~ScopedSession() {
    if (!released_) {
      if (logged_in_) fl_->C_Logout(h_);
      fl_->C_CloseSession(h_);
    }
  }
  ScopedSession(const ScopedSession &) = delete;
  ScopedSession &operator=(const ScopedSession &) = delete;

  CK_SESSION_HANDLE handle() const { return h_; }
  void set_logged_in(bool v) { logged_in_ = v; }
  bool logged_in() const { return logged_in_; }
  // Chuyển quyền sở hữu phiên cho nơi khác (phiên dài).
  CK_SESSION_HANDLE Release() {
    released_ = true;
    return h_;
  }

 private:
  CK_FUNCTION_LIST *fl_;
  CK_SESSION_HANDLE h_ = 0;
  bool logged_in_ = false;
  bool released_ = false;
};

// Phiên dài đang mở, theo ID trả về cho Dart.
struct OpenedSession {
  std::string module_path;
  CK_FUNCTION_LIST *fl = nullptr;
  CK_SLOT_ID slot = 0;
  CK_SESSION_HANDLE handle = 0;
  bool logged_in = false;
};

std::map<int64_t, OpenedSession> &Sessions() {
  static std::map<int64_t, OpenedSession> sessions;
  return sessions;
}

bool HasOpenSession(const std::string &module_path, CK_SLOT_ID slot) {
  for (const auto &kv : Sessions()) {
    if (kv.second.module_path == module_path && kv.second.slot == slot) {
      return true;
    }
  }
  return false;
}

std::vector<CK_SLOT_ID> SlotsWithToken(CK_FUNCTION_LIST *fl) {
  CK_ULONG count = 0;
  Check(fl->C_GetSlotList(CK_TRUE, nullptr, &count), "Liệt kê khe token");
  std::vector<CK_SLOT_ID> slots(count);
  if (count > 0) {
    Check(fl->C_GetSlotList(CK_TRUE, slots.data(), &count),
          "Liệt kê khe token");
    slots.resize(count);
  }
  return slots;
}

CK_TOKEN_INFO ReadTokenInfo(CK_FUNCTION_LIST *fl, CK_SLOT_ID slot) {
  CK_TOKEN_INFO info = {};
  Check(fl->C_GetTokenInfo(slot, &info), "Đọc thông tin token");
  return info;
}

unsigned long Limit(CK_ULONG v) {
  return v == CK_UNAVAILABLE_INFORMATION ? 0 : static_cast<unsigned long>(v);
}

TokenInfo ToTokenInfo(CK_SLOT_ID slot, const CK_TOKEN_INFO &info) {
  TokenInfo t;
  t.slot_id = slot;
  t.label = Trim(info.label);
  t.serial = Trim(info.serialNumber);
  t.manufacturer = Trim(info.manufacturerID);
  t.model = Trim(info.model);
  t.login_required = (info.flags & CKF_LOGIN_REQUIRED) != 0;
  t.protected_auth_path = (info.flags & CKF_PROTECTED_AUTHENTICATION_PATH) != 0;
  t.pin_count_low = (info.flags & CKF_USER_PIN_COUNT_LOW) != 0;
  t.pin_final_try = (info.flags & CKF_USER_PIN_FINAL_TRY) != 0;
  t.pin_locked = (info.flags & CKF_USER_PIN_LOCKED) != 0;
  t.pin_to_be_changed = (info.flags & CKF_USER_PIN_TO_BE_CHANGED) != 0;
  t.min_pin_len = Limit(info.ulMinPinLen);
  t.max_pin_len = Limit(info.ulMaxPinLen);
  return t;
}

std::vector<CK_OBJECT_HANDLE> FindObjects(CK_FUNCTION_LIST *fl,
                                          CK_SESSION_HANDLE s,
                                          std::vector<CK_ATTRIBUTE> templ) {
  Check(fl->C_FindObjectsInit(s, templ.data(),
                              static_cast<CK_ULONG>(templ.size())),
        "Tìm đối tượng trên token");
  std::vector<CK_OBJECT_HANDLE> found;
  CK_OBJECT_HANDLE batch[32];
  for (;;) {
    CK_ULONG n = 0;
    CK_RV rv = fl->C_FindObjects(s, batch, 32, &n);
    if (rv != CKR_OK) {
      fl->C_FindObjectsFinal(s);
      Throw(rv, "Tìm đối tượng trên token");
    }
    if (n == 0) break;
    found.insert(found.end(), batch, batch + n);
  }
  fl->C_FindObjectsFinal(s);
  return found;
}

// Đọc một thuộc tính dạng byte. Trả về rỗng nếu thuộc tính không có hoặc
// không đọc được (ví dụ thuộc tính nhạy cảm).
std::vector<uint8_t> ReadBytes(CK_FUNCTION_LIST *fl, CK_SESSION_HANDLE s,
                               CK_OBJECT_HANDLE obj, CK_ATTRIBUTE_TYPE type) {
  CK_ATTRIBUTE attr = {type, nullptr, 0};
  if (fl->C_GetAttributeValue(s, obj, &attr, 1) != CKR_OK ||
      attr.ulValueLen == CK_UNAVAILABLE_INFORMATION || attr.ulValueLen == 0) {
    return {};
  }
  std::vector<uint8_t> value(attr.ulValueLen);
  attr.pValue = value.data();
  if (fl->C_GetAttributeValue(s, obj, &attr, 1) != CKR_OK ||
      attr.ulValueLen == CK_UNAVAILABLE_INFORMATION) {
    return {};
  }
  value.resize(attr.ulValueLen);
  return value;
}

bool ReadUlong(CK_FUNCTION_LIST *fl, CK_SESSION_HANDLE s, CK_OBJECT_HANDLE obj,
               CK_ATTRIBUTE_TYPE type, CK_ULONG *out) {
  CK_ATTRIBUTE attr = {type, out, sizeof(CK_ULONG)};
  return fl->C_GetAttributeValue(s, obj, &attr, 1) == CKR_OK &&
         attr.ulValueLen == sizeof(CK_ULONG);
}

CK_SLOT_ID SelectSlot(CK_FUNCTION_LIST *fl, const TokenRef &ref) {
  const auto slots = SlotsWithToken(fl);
  if (slots.empty()) {
    throw Pkcs11Error("COMMUNICATION_ERROR",
                      "Không tìm thấy USB token. Hãy cắm token vào máy.");
  }
  if (!ref.token_serial.empty()) {
    for (CK_SLOT_ID slot : slots) {
      CK_TOKEN_INFO info = {};
      if (fl->C_GetTokenInfo(slot, &info) == CKR_OK &&
          Trim(info.serialNumber) == ref.token_serial) {
        return slot;
      }
    }
    throw Pkcs11Error("COMMUNICATION_ERROR",
                      "Không tìm thấy token có số serial " + ref.token_serial +
                          ". Hãy cắm đúng token.");
  }
  if (ref.has_slot_id) {
    for (CK_SLOT_ID slot : slots) {
      if (slot == ref.slot_id) return slot;
    }
    throw Pkcs11Error("COMMUNICATION_ERROR",
                      "Không tìm thấy token ở khe " +
                          std::to_string(ref.slot_id) + ".");
  }
  if (slots.size() > 1) {
    throw Pkcs11Error("INVALID_PARAMETERS",
                      "Có nhiều token đang cắm: hãy chỉ định token cần dùng.");
  }
  return slots.front();
}

// Đăng nhập. Trả về true nếu chính lần gọi này đăng nhập (cần đăng xuất).
bool Login(CK_FUNCTION_LIST *fl, CK_SESSION_HANDLE s, CK_SLOT_ID slot,
           const std::string &pin) {
  const CK_TOKEN_INFO info = ReadTokenInfo(fl, slot);
  CK_RV rv;
  if (pin.empty()) {
    if (info.flags & CKF_PROTECTED_AUTHENTICATION_PATH) {
      // PIN được nhập trên chính thiết bị.
      rv = fl->C_Login(s, CKU_USER, nullptr, 0);
    } else if (info.flags & CKF_LOGIN_REQUIRED) {
      throw Pkcs11Error("INVALID_PARAMETERS", "Cần nhập mã PIN của token.");
    } else {
      return false;
    }
  } else {
    std::vector<CK_UTF8CHAR> pin_bytes(pin.begin(), pin.end());
    rv = fl->C_Login(s, CKU_USER, pin_bytes.data(),
                     static_cast<CK_ULONG>(pin_bytes.size()));
  }
  if (rv == CKR_USER_ALREADY_LOGGED_IN) return false;
  if (rv != CKR_OK) {
    std::string hint;
    CK_TOKEN_INFO after = {};
    if (fl->C_GetTokenInfo(slot, &after) == CKR_OK) {
      hint = PinRetryHint(after.flags);
    }
    Throw(rv, "Đăng nhập token", hint);
  }
  return true;
}

// Tìm khóa bí mật theo CKA_ID và kiểm tra loại khóa hợp với cơ chế.
// Trả về handle; *key_id được điền CKA_ID thật của khóa nếu ban đầu rỗng.
CK_OBJECT_HANDLE FindKey(CK_FUNCTION_LIST *fl, CK_SESSION_HANDLE s,
                         std::vector<uint8_t> *key_id, Mechanism mech) {
  // Khóa bí mật thường là đối tượng private: chỉ tìm được sau khi đăng nhập.
  CK_OBJECT_CLASS key_class = CKO_PRIVATE_KEY;
  std::vector<CK_ATTRIBUTE> templ = {
      {CKA_CLASS, &key_class, sizeof(key_class)}};
  if (!key_id->empty()) {
    templ.push_back(
        {CKA_ID, key_id->data(), static_cast<CK_ULONG>(key_id->size())});
  }
  const auto keys = FindObjects(fl, s, templ);
  if (keys.empty()) {
    throw Pkcs11Error("INVALID_PARAMETERS",
                      key_id->empty()
                          ? "Không tìm thấy khóa bí mật nào trên token."
                          : "Không tìm thấy khóa bí mật ứng với chứng thư đã "
                            "chọn.");
  }
  if (keys.size() > 1 && key_id->empty()) {
    throw Pkcs11Error("INVALID_PARAMETERS",
                      "Token có nhiều khóa: hãy chọn chứng thư cần dùng.");
  }
  const CK_OBJECT_HANDLE key = keys.front();

  CK_KEY_TYPE key_type = 0;
  if (ReadUlong(fl, s, key, CKA_KEY_TYPE, &key_type)) {
    const CK_KEY_TYPE want = mech == Mechanism::kEcdsa ? CKK_EC : CKK_RSA;
    if (key_type != want) {
      throw Pkcs11Error(
          "OPERATION_NOT_SUPPORTED",
          key_type == CKK_RSA   ? "Khóa trên token là RSA, không dùng được ECDSA."
          : key_type == CKK_EC ? "Khóa trên token là EC: thao tác này cần khóa RSA."
                               : "Loại khóa trên token chưa được hỗ trợ.");
    }
  }
  if (key_id->empty()) *key_id = ReadBytes(fl, s, key, CKA_ID);
  return key;
}

CK_MECHANISM ToMechanism(Mechanism m) {
  return {m == Mechanism::kEcdsa ? CKM_ECDSA : CKM_RSA_PKCS, nullptr, 0};
}

void CheckData(const KeyOperation &op, const char *what) {
  if (op.data.empty()) {
    throw Pkcs11Error("INVALID_PARAMETERS",
                      std::string("Dữ liệu cần ") + what + " đang rỗng.");
  }
}

SignResult SignWith(CK_FUNCTION_LIST *fl, CK_SESSION_HANDLE s,
                    const KeyOperation &op) {
  std::vector<uint8_t> key_id = op.key_id;
  const CK_OBJECT_HANDLE key = FindKey(fl, s, &key_id, op.mechanism);

  CK_MECHANISM mech = ToMechanism(op.mechanism);
  Check(fl->C_SignInit(s, &mech, key), "Khởi tạo ký");
  SignResult out;
  std::vector<uint8_t> data = op.data;
  CK_ULONG len = kMaxOutputLen;
  out.signature.resize(len);
  Check(fl->C_Sign(s, data.data(), static_cast<CK_ULONG>(data.size()),
                   out.signature.data(), &len),
        "Ký số");
  out.signature.resize(len);

  if (!key_id.empty()) {
    CK_OBJECT_CLASS cert_class = CKO_CERTIFICATE;
    const auto certs = FindObjects(
        fl, s,
        {{CKA_CLASS, &cert_class, sizeof(cert_class)},
         {CKA_ID, key_id.data(), static_cast<CK_ULONG>(key_id.size())}});
    for (CK_OBJECT_HANDLE c : certs) {
      out.certificate = ReadBytes(fl, s, c, CKA_VALUE);
      if (!out.certificate.empty()) break;
    }
  }
  return out;
}

std::vector<uint8_t> DecryptWith(CK_FUNCTION_LIST *fl, CK_SESSION_HANDLE s,
                                 const KeyOperation &op) {
  if (op.mechanism != Mechanism::kRsaPkcs) {
    throw Pkcs11Error("OPERATION_NOT_SUPPORTED",
                      "Chỉ hỗ trợ giải mã RSA PKCS#1 v1.5.");
  }
  std::vector<uint8_t> key_id = op.key_id;
  const CK_OBJECT_HANDLE key = FindKey(fl, s, &key_id, op.mechanism);
  CK_MECHANISM mech = ToMechanism(op.mechanism);
  Check(fl->C_DecryptInit(s, &mech, key), "Khởi tạo giải mã");
  std::vector<uint8_t> data = op.data;
  // Bản rõ RSA không dài hơn bản mã.
  CK_ULONG len = static_cast<CK_ULONG>(
      data.size() > kMaxOutputLen ? data.size() : kMaxOutputLen);
  std::vector<uint8_t> out(len);
  Check(fl->C_Decrypt(s, data.data(), static_cast<CK_ULONG>(data.size()),
                      out.data(), &len),
        "Giải mã");
  out.resize(len);
  return out;
}

// Thao tác một lần: chọn token, mở phiên, đăng nhập, chạy [fn], đăng xuất.
template <typename Fn>
auto WithLogin(const TokenRef &ref, const std::string &pin, Fn fn)
    -> decltype(fn(static_cast<CK_FUNCTION_LIST *>(nullptr),
                   CK_SESSION_HANDLE{})) {
  CK_FUNCTION_LIST *fl = Module::Get(ref.module_path).fl();
  const CK_SLOT_ID slot = SelectSlot(fl, ref);
  if (HasOpenSession(ref.module_path, slot)) {
    throw Pkcs11Error("INVALID_PARAMETERS",
                      "Token đang có phiên đăng nhập mở: hãy dùng phiên đó "
                      "hoặc đóng phiên trước.");
  }
  ScopedSession session(fl, slot);
  session.set_logged_in(Login(fl, session.handle(), slot, pin));
  return fn(fl, session.handle());
}

OpenedSession &FindSession(int64_t id) {
  auto it = Sessions().find(id);
  if (it == Sessions().end()) {
    throw Pkcs11Error("INVALID_PARAMETERS", "Phiên PKCS#11 đã đóng.");
  }
  return it->second;
}

}  // namespace

std::string EnsureUtf8(const std::string &s) {
  if (IsValidUtf8(s)) return s;
#ifdef _WIN32
  const int n = static_cast<int>(s.size());
  const int wlen = MultiByteToWideChar(CP_ACP, 0, s.data(), n, nullptr, 0);
  if (wlen > 0) {
    std::wstring w(static_cast<size_t>(wlen), L'\0');
    MultiByteToWideChar(CP_ACP, 0, s.data(), n, &w[0], wlen);
    const int len = WideCharToMultiByte(CP_UTF8, 0, w.data(), wlen, nullptr, 0,
                                        nullptr, nullptr);
    if (len > 0) {
      std::string out(static_cast<size_t>(len), '\0');
      WideCharToMultiByte(CP_UTF8, 0, w.data(), wlen, &out[0], len, nullptr,
                          nullptr);
      if (IsValidUtf8(out)) return out;
    }
  }
#endif
  // Latin-1 → UTF-8: luôn ra UTF-8 hợp lệ.
  std::string out;
  out.reserve(s.size() * 2);
  for (unsigned char c : s) {
    if (c < 0x80) {
      out += static_cast<char>(c);
    } else {
      out += static_cast<char>(0xC0 | (c >> 6));
      out += static_cast<char>(0x80 | (c & 0x3F));
    }
  }
  return out;
}

std::vector<CertificateInfo> ListCertificates(const std::string &module_path) {
  std::lock_guard<std::mutex> lock(GlobalMutex());
  CK_FUNCTION_LIST *fl = Module::Get(module_path).fl();

  std::vector<CertificateInfo> result;
  for (CK_SLOT_ID slot : SlotsWithToken(fl)) {
    // Một khe lỗi (token chưa khởi tạo, bị rút giữa chừng...) không được làm
    // hỏng danh sách của các token khác.
    try {
      const TokenInfo token = ToTokenInfo(slot, ReadTokenInfo(fl, slot));
      ScopedSession session(fl, slot);

      CK_OBJECT_CLASS cls = CKO_CERTIFICATE;
      CK_CERTIFICATE_TYPE type = CKC_X_509;
      auto certs = FindObjects(fl, session.handle(),
                               {{CKA_CLASS, &cls, sizeof(cls)},
                                {CKA_CERTIFICATE_TYPE, &type, sizeof(type)}});
      for (CK_OBJECT_HANDLE obj : certs) {
        CertificateInfo c;
        c.der = ReadBytes(fl, session.handle(), obj, CKA_VALUE);
        if (c.der.empty()) continue;
        c.token = token;
        c.id = ReadBytes(fl, session.handle(), obj, CKA_ID);
        const auto label = ReadBytes(fl, session.handle(), obj, CKA_LABEL);
        c.label = EnsureUtf8(std::string(label.begin(), label.end()));
        result.push_back(std::move(c));
      }
    } catch (const Pkcs11Error &) {
      continue;
    }
  }
  return result;
}

TokenInfo GetTokenInfo(const TokenRef &ref) {
  std::lock_guard<std::mutex> lock(GlobalMutex());
  CK_FUNCTION_LIST *fl = Module::Get(ref.module_path).fl();
  const CK_SLOT_ID slot = SelectSlot(fl, ref);
  return ToTokenInfo(slot, ReadTokenInfo(fl, slot));
}

SignResult Sign(const TokenRef &ref, const std::string &pin,
                const KeyOperation &op) {
  CheckData(op, "ký");
  std::lock_guard<std::mutex> lock(GlobalMutex());
  return WithLogin(ref, pin, [&](CK_FUNCTION_LIST *fl, CK_SESSION_HANDLE s) {
    return SignWith(fl, s, op);
  });
}

std::vector<uint8_t> Decrypt(const TokenRef &ref, const std::string &pin,
                             const KeyOperation &op) {
  CheckData(op, "giải mã");
  std::lock_guard<std::mutex> lock(GlobalMutex());
  return WithLogin(ref, pin, [&](CK_FUNCTION_LIST *fl, CK_SESSION_HANDLE s) {
    return DecryptWith(fl, s, op);
  });
}

int64_t OpenSession(const TokenRef &ref, const std::string &pin) {
  std::lock_guard<std::mutex> lock(GlobalMutex());
  CK_FUNCTION_LIST *fl = Module::Get(ref.module_path).fl();
  const CK_SLOT_ID slot = SelectSlot(fl, ref);
  if (HasOpenSession(ref.module_path, slot)) {
    throw Pkcs11Error("INVALID_PARAMETERS",
                      "Token đã có phiên đăng nhập mở: hãy đóng phiên đó trước.");
  }
  ScopedSession session(fl, slot);
  session.set_logged_in(Login(fl, session.handle(), slot, pin));

  static int64_t next_id = 1;
  const int64_t id = next_id++;
  OpenedSession opened;
  opened.module_path = ref.module_path;
  opened.fl = fl;
  opened.slot = slot;
  opened.logged_in = session.logged_in();
  opened.handle = session.Release();
  Sessions()[id] = opened;
  return id;
}

SignResult SessionSign(int64_t id, const KeyOperation &op) {
  CheckData(op, "ký");
  std::lock_guard<std::mutex> lock(GlobalMutex());
  const OpenedSession &s = FindSession(id);
  return SignWith(s.fl, s.handle, op);
}

std::vector<uint8_t> SessionDecrypt(int64_t id, const KeyOperation &op) {
  CheckData(op, "giải mã");
  std::lock_guard<std::mutex> lock(GlobalMutex());
  const OpenedSession &s = FindSession(id);
  return DecryptWith(s.fl, s.handle, op);
}

void CloseSession(int64_t id) {
  std::lock_guard<std::mutex> lock(GlobalMutex());
  auto it = Sessions().find(id);
  if (it == Sessions().end()) return;
  const OpenedSession s = it->second;
  Sessions().erase(it);
  // Lỗi ở đây (token đã bị rút...) không có gì để xử lý thêm.
  if (s.logged_in) s.fl->C_Logout(s.handle);
  s.fl->C_CloseSession(s.handle);
}

}  // namespace pkcs11
}  // namespace nfcsigner
