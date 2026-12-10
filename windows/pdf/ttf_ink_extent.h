// Đỉnh và đáy phần chữ thật sự vẽ ra, đọc khung bao glyph trong file TrueType.
//
// Dùng để căn giữa khối chữ của hình chữ ký theo chiều dọc theo nét chữ thật
// (dấu chồng tiếng Việt như "Ấ", chân chữ như "g"), không theo ascent/descent
// chung của font — giống Android (iText) và bộ vẽ Dart.
//
// Chỉ đọc các bảng head, cmap (format 4 / 12), loca, glyf. Không phụ thuộc
// PoDoFo hay Windows API.
#pragma once

#include <cstdint>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace nfcsigner {

class TtfInkExtent {
 public:
  // Không đọc được font: ok() == false, mọi truy vấn trả false.
  explicit TtfInkExtent(const std::string &path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return;
    data_.assign(std::istreambuf_iterator<char>(f),
                 std::istreambuf_iterator<char>());
    ok_ = Parse();
  }

  bool ok() const { return ok_; }

  // Đỉnh và đáy (pt, tính từ đường chân chữ, đáy âm nếu dưới chân chữ) của
  // [utf8] ở cỡ [size]. false nếu font không đọc được, hoặc có ký tự không
  // có trong font hay không có nét nào — khi đó dùng số đo chung của font.
  bool Extent(const std::string &utf8, double size, double &top,
              double &bottom) const {
    if (!ok_) return false;
    int yMax = INT32_MIN, yMin = INT32_MAX;
    for (size_t i = 0; i < utf8.size();) {
      uint32_t cp = DecodeUtf8(utf8, i);
      if (cp == ' ' || cp == '\t' || cp == 0xA0) continue;
      uint32_t gid = GlyphId(cp);
      if (gid == 0) return false;  // thiếu glyph: không đoán được
      int lo, hi;
      if (!GlyphY(gid, lo, hi)) continue;  // glyph rỗng
      if (hi > yMax) yMax = hi;
      if (lo < yMin) yMin = lo;
    }
    if (yMax < yMin) return false;
    top = yMax * size / unitsPerEm_;
    bottom = yMin * size / unitsPerEm_;
    return true;
  }

 private:
  uint32_t U8(size_t o) const { return static_cast<uint8_t>(data_[o]); }
  uint32_t U16(size_t o) const { return (U8(o) << 8) | U8(o + 1); }
  int32_t S16(size_t o) const { return static_cast<int16_t>(U16(o)); }
  uint32_t U32(size_t o) const { return (U16(o) << 16) | U16(o + 2); }
  bool Has(size_t o, size_t n) const {
    return o <= data_.size() && n <= data_.size() - o;
  }

  bool Parse() {
    if (!Has(0, 12)) return false;
    const uint32_t numTables = U16(4);
    if (!Has(12, numTables * 16)) return false;
    for (uint32_t i = 0; i < numTables; i++) {
      const size_t r = 12 + i * 16;
      const std::string tag(&data_[r], 4);
      const size_t off = U32(r + 8), len = U32(r + 12);
      if (!Has(off, len)) return false;
      if (tag == "head") head_ = off;
      else if (tag == "cmap") cmap_ = off;
      else if (tag == "loca") { loca_ = off; locaLen_ = len; }
      else if (tag == "glyf") { glyf_ = off; glyfLen_ = len; }
    }
    if (!head_ || !cmap_ || !loca_ || !glyf_ || !Has(head_, 54)) return false;
    unitsPerEm_ = U16(head_ + 18);
    longLoca_ = S16(head_ + 50) != 0;
    if (unitsPerEm_ <= 0) return false;

    // Bảng con Unicode: ưu tiên format 12 (đủ mọi mã), rồi format 4 (BMP).
    if (!Has(cmap_, 4)) return false;
    const uint32_t n = U16(cmap_ + 2);
    if (!Has(cmap_ + 4, n * 8)) return false;
    for (uint32_t i = 0; i < n; i++) {
      const size_t r = cmap_ + 4 + i * 8;
      const uint32_t pid = U16(r), eid = U16(r + 2);
      const size_t sub = cmap_ + U32(r + 4);
      const bool unicode = pid == 0 || (pid == 3 && (eid == 1 || eid == 10));
      if (!unicode || !Has(sub, 2)) continue;
      const uint32_t fmt = U16(sub);
      if (fmt == 12 && Has(sub, 16)) cmap12_ = sub;
      if (fmt == 4 && Has(sub, 14)) cmap4_ = sub;
    }
    return cmap12_ || cmap4_;
  }

  uint32_t GlyphId(uint32_t cp) const {
    if (cmap12_) {
      const uint32_t groups = U32(cmap12_ + 12);
      if (Has(cmap12_ + 16, static_cast<size_t>(groups) * 12)) {
        for (uint32_t g = 0; g < groups; g++) {
          const size_t r = cmap12_ + 16 + g * 12;
          const uint32_t start = U32(r), end = U32(r + 4);
          if (cp >= start && cp <= end) return U32(r + 8) + (cp - start);
        }
        return 0;
      }
    }
    if (!cmap4_ || cp > 0xFFFF) return 0;
    const uint32_t segX2 = U16(cmap4_ + 6);
    const size_t ends = cmap4_ + 14, starts = ends + segX2 + 2,
                 deltas = starts + segX2, ranges = deltas + segX2;
    if (!Has(ends, segX2 * 4 + 2)) return 0;
    for (uint32_t s = 0; s < segX2; s += 2) {
      if (cp > U16(ends + s)) continue;
      const uint32_t start = U16(starts + s);
      if (cp < start) return 0;
      const uint32_t delta = U16(deltas + s), ro = U16(ranges + s);
      if (ro == 0) return (cp + delta) & 0xFFFF;
      const size_t at = ranges + s + ro + (cp - start) * 2;
      if (!Has(at, 2)) return 0;
      const uint32_t g = U16(at);
      return g == 0 ? 0 : (g + delta) & 0xFFFF;
    }
    return 0;
  }

  // yMin / yMax của glyph (đơn vị font); false nếu glyph rỗng.
  bool GlyphY(uint32_t gid, int &yMin, int &yMax) const {
    size_t a, b;
    if (longLoca_) {
      if ((gid + 2) * 4 > locaLen_) return false;
      a = U32(loca_ + gid * 4);
      b = U32(loca_ + gid * 4 + 4);
    } else {
      if ((gid + 2) * 2 > locaLen_) return false;
      a = U16(loca_ + gid * 2) * 2u;
      b = U16(loca_ + gid * 2 + 2) * 2u;
    }
    if (b <= a || b > glyfLen_ || b - a < 10) return false;
    yMin = S16(glyf_ + a + 4);
    yMax = S16(glyf_ + a + 8);
    return yMax > yMin;
  }

  static uint32_t DecodeUtf8(const std::string &s, size_t &i) {
    const uint32_t c = static_cast<uint8_t>(s[i++]);
    int more = c >= 0xF0 ? 3 : c >= 0xE0 ? 2 : c >= 0xC0 ? 1 : 0;
    uint32_t cp = more == 3 ? c & 0x07 : more == 2 ? c & 0x0F
                : more == 1 ? c & 0x1F : c;
    for (; more > 0 && i < s.size(); more--)
      cp = (cp << 6) | (static_cast<uint8_t>(s[i++]) & 0x3F);
    return cp;
  }

  std::string data_;
  bool ok_ = false;
  size_t head_ = 0, cmap_ = 0, loca_ = 0, glyf_ = 0;
  size_t locaLen_ = 0, glyfLen_ = 0, cmap4_ = 0, cmap12_ = 0;
  double unitsPerEm_ = 0;
  bool longLoca_ = false;
};

}  // namespace nfcsigner
