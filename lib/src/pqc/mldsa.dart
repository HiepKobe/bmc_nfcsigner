import 'dart:typed_data';

import 'package:pointycastle/digests/shake.dart';

/// Bộ tham số ML-DSA (FIPS 204).
enum MlDsaParameterSet {
  /// Mức an toàn 2.
  mlDsa44(44, 4, 4, 2, 39, 128, 1 << 17, (_q - 1) ~/ 88, 80),

  /// Mức an toàn 3.
  mlDsa65(65, 6, 5, 4, 49, 192, 1 << 19, (_q - 1) ~/ 32, 55),

  /// Mức an toàn 5.
  mlDsa87(87, 8, 7, 2, 60, 256, 1 << 19, (_q - 1) ~/ 32, 75);

  /// Mã trên applet PQC của S-USB (44, 65, 87).
  final int id;
  /// Tham số của FIPS 204 (Bảng 1).
  final int k, l, eta, tau, lambda, gamma1, gamma2, omega;

  const MlDsaParameterSet(this.id, this.k, this.l, this.eta, this.tau,
      this.lambda, this.gamma1, this.gamma2, this.omega);

  static MlDsaParameterSet? fromId(int id) {
    for (final p in values) {
      if (p.id == id) return p;
    }
    return null;
  }

  /// Tên theo FIPS 204, ví dụ `ML-DSA-87`.
  String get label => 'ML-DSA-$id';
  int get _beta => tau * eta;
  int get _cTildeBytes => lambda ~/ 4;
  int get _zBits => gamma1 == (1 << 17) ? 18 : 20;
  int get _zBytes => 32 * _zBits;
  int get _w1Bits => gamma2 == (_q - 1) ~/ 88 ? 6 : 4;

  /// Độ dài khoá công khai (byte).
  int get publicKeyLength => 32 + 320 * k;

  /// Độ dài chữ ký (byte).
  int get signatureLength => _cTildeBytes + l * _zBytes + omega + k;
}

const int _q = 8380417;
const int _n = 256;
const int _d = 13;
const int _qInv = 58728449; // q^-1 mod 2^32
const int _mont = -4186625; // 2^32 mod q

int _montgomeryReduce(int a) {
  final t = ((a & 0xFFFFFFFF) * _qInv).toSigned(32);
  return (a - t * _q) >> 32;
}

int _reduce32(int a) => a - ((a + (1 << 22)) >> 23) * _q;
int _caddq(int a) => a < 0 ? a + _q : a;

final Int32List _zetas = () {
  int powMod(int b, int e) {
    var r = 1;
    b %= _q;
    while (e > 0) {
      if (e & 1 == 1) r = r * b % _q;
      b = b * b % _q;
      e >>= 1;
    }
    return r;
  }

  int brv8(int x) {
    var r = 0;
    for (var i = 0; i < 8; i++) {
      r |= ((x >> i) & 1) << (7 - i);
    }
    return r;
  }

  final mont = ((_mont % _q) + _q) % _q;
  final z = Int32List(_n);
  for (var i = 1; i < _n; i++) {
    var v = powMod(1753, brv8(i)) * mont % _q;
    if (v > _q ~/ 2) v -= _q;
    z[i] = v;
  }
  return z;
}();

void _ntt(Int32List a) {
  var k = 0;
  for (var len = 128; len > 0; len >>= 1) {
    for (var start = 0; start < _n; start += 2 * len) {
      final zeta = _zetas[++k];
      for (var j = start; j < start + len; j++) {
        final t = _montgomeryReduce(zeta * a[j + len]);
        a[j + len] = a[j] - t;
        a[j] = a[j] + t;
      }
    }
  }
}

void _invNttToMont(Int32List a) {
  const f = 41978;
  var k = _n;
  for (var len = 1; len < _n; len <<= 1) {
    for (var start = 0; start < _n; start += 2 * len) {
      final zeta = -_zetas[--k];
      for (var j = start; j < start + len; j++) {
        final t = a[j];
        a[j] = t + a[j + len];
        a[j + len] = _montgomeryReduce(zeta * (t - a[j + len]));
      }
    }
  }
  for (var i = 0; i < _n; i++) {
    a[i] = _montgomeryReduce(f * a[i]);
  }
}

/// SHAKE đọc dần (XOF).
class _Xof {
  final SHAKEDigest _d;
  _Xof(int bits) : _d = SHAKEDigest(bits);
  void absorb(List<int> data) {
    final b = data is Uint8List ? data : Uint8List.fromList(data);
    _d.update(b, 0, b.length);
  }

  Uint8List squeeze(int n) {
    final out = Uint8List(n);
    _d.doOutput(out, 0, n);
    return out;
  }
}

/// Giải nén 256 giá trị [bits] bit (thứ tự bit little-endian).
void _unpack(Uint8List src, int off, int bits, void Function(int i, int v) f) {
  final mask = (1 << bits) - 1;
  var acc = 0, n = 0, p = off;
  for (var i = 0; i < _n; i++) {
    while (n < bits) {
      acc |= src[p++] << n;
      n += 8;
    }
    f(i, acc & mask);
    acc >>= bits;
    n -= bits;
  }
}

Uint8List _pack(int bits, int Function(int i) f) {
  final out = Uint8List(32 * bits);
  var acc = 0, n = 0, o = 0;
  for (var i = 0; i < _n; i++) {
    acc |= f(i) << n;
    n += bits;
    while (n >= 8) {
      out[o++] = acc & 0xFF;
      acc >>= 8;
      n -= 8;
    }
  }
  return out;
}

Int32List _sampleA(Uint8List rho, int r, int s) {
  final x = _Xof(128)
    ..absorb(rho)
    ..absorb([s, r]);
  final a = Int32List(_n);
  var ctr = 0;
  while (ctr < _n) {
    final buf = x.squeeze(168);
    for (var p = 0; p + 3 <= buf.length && ctr < _n; p += 3) {
      final t = buf[p] | (buf[p + 1] << 8) | ((buf[p + 2] & 0x7F) << 16);
      if (t < _q) a[ctr++] = t;
    }
  }
  return a;
}

Int32List _sampleInBall(Uint8List cTilde, int tau) {
  final x = _Xof(256)..absorb(cTilde);
  var buf = x.squeeze(136);
  var signs = 0;
  // 8 byte dấu, tách đôi để không tràn số nguyên 64 bit có dấu khi dịch.
  final lo = buf[0] | (buf[1] << 8) | (buf[2] << 16) | (buf[3] << 24);
  final hi = buf[4] | (buf[5] << 8) | (buf[6] << 16) | (buf[7] << 24);
  var pos = 8, bit = 0;
  final c = Int32List(_n);
  for (var i = _n - tau; i < _n; i++) {
    int b;
    do {
      if (pos >= buf.length) {
        buf = x.squeeze(136);
        pos = 0;
      }
      b = buf[pos++];
    } while (b > i);
    signs = bit < 32 ? (lo >> bit) & 1 : (hi >> (bit - 32)) & 1;
    bit++;
    c[i] = c[b];
    c[b] = 1 - 2 * signs;
  }
  return c;
}

(int, int) _decompose(int a, int gamma2) {
  var a1 = (a + 127) >> 7;
  if (gamma2 == (_q - 1) ~/ 32) {
    a1 = (a1 * 1025 + (1 << 21)) >> 22;
    a1 &= 15;
  } else {
    a1 = (a1 * 11275 + (1 << 23)) >> 24;
    if (a1 > 43) a1 = 0;
  }
  var a0 = a - a1 * 2 * gamma2;
  if (a0 > (_q - 1) ~/ 2) a0 -= _q;
  return (a1, a0);
}

int _useHint(int a, bool hint, int gamma2) {
  final (a1, a0) = _decompose(a, gamma2);
  if (!hint) return a1;
  if (gamma2 == (_q - 1) ~/ 32) return a0 > 0 ? (a1 + 1) & 15 : (a1 - 1) & 15;
  if (a0 > 0) return a1 == 43 ? 0 : a1 + 1;
  return a1 == 0 ? 43 : a1 - 1;
}

/// ML-DSA phía máy chủ: tính `mu` và **kiểm chữ ký** (FIPS 204). Không ký —
/// khoá bí mật chỉ nằm trong S-USB.
class MlDsa {
  MlDsa._();

  /// `tr = SHAKE256(pk, 64)`.
  static Uint8List publicKeyHash(Uint8List publicKey) =>
      (_Xof(256)..absorb(publicKey)).squeeze(64);

  /// `mu = SHAKE256(tr ‖ 00 ‖ |ctx| ‖ ctx ‖ M, 64)` — đại diện thông điệp của
  /// ML-DSA "thuần" (FIPS 204 Algorithm 2, bước 10 và Algorithm 7, bước 6).
  static Uint8List messageRepresentative(Uint8List tr, List<int> message,
      {List<int> context = const []}) {
    if (tr.length != 64) throw ArgumentError('tr phải dài 64 byte');
    if (context.length > 255) {
      throw ArgumentError('context của ML-DSA tối đa 255 byte');
    }
    final x = _Xof(256)
      ..absorb(tr)
      ..absorb([0, context.length])
      ..absorb(context)
      ..absorb(message);
    return x.squeeze(64);
  }

  /// ML-DSA.Verify(pk, M, σ, ctx).
  static bool verify(MlDsaParameterSet p, Uint8List publicKey,
      List<int> message, Uint8List signature,
      {List<int> context = const []}) {
    if (context.length > 255 || publicKey.length != p.publicKeyLength) {
      return false;
    }
    final mu = messageRepresentative(publicKeyHash(publicKey), message,
        context: context);
    return verifyMu(p, publicKey, mu, signature);
  }

  /// Kiểm chữ ký trên `mu` đã tính sẵn (FIPS 204 Algorithm 8 từ bước 8).
  static bool verifyMu(MlDsaParameterSet p, Uint8List publicKey, Uint8List mu,
      Uint8List sig) {
    if (publicKey.length != p.publicKeyLength ||
        sig.length != p.signatureLength ||
        mu.length != 64) {
      return false;
    }
    final ct = p._cTildeBytes;
    final hOff = ct + p.l * p._zBytes;

    // Gợi ý: vị trí tăng dần trong từng hàng, phần thừa phải bằng 0.
    final hintEnd = List<int>.filled(p.k, 0);
    var idx = 0;
    for (var i = 0; i < p.k; i++) {
      final end = sig[hOff + p.omega + i];
      if (end < idx || end > p.omega) return false;
      final first = idx;
      for (; idx < end; idx++) {
        if (idx > first && sig[hOff + idx - 1] >= sig[hOff + idx]) return false;
      }
      hintEnd[i] = end;
    }
    for (; idx < p.omega; idx++) {
      if (sig[hOff + idx] != 0) return false;
    }

    final rho = Uint8List.sublistView(publicKey, 0, 32);
    final zHat = <Int32List>[];
    final bound = p.gamma1 - p._beta;
    for (var j = 0; j < p.l; j++) {
      final z = Int32List(_n);
      var bad = false;
      _unpack(sig, ct + j * p._zBytes, p._zBits, (i, v) {
        final c = p.gamma1 - v;
        if (c >= bound || c <= -bound) bad = true;
        z[i] = c;
      });
      if (bad) return false;
      _ntt(z);
      zHat.add(z);
    }
    final cHat = _sampleInBall(Uint8List.sublistView(sig, 0, ct), p.tau);
    _ntt(cHat);

    final hc = _Xof(256)..absorb(mu);
    var start = 0;
    for (var i = 0; i < p.k; i++) {
      final t = Int32List(_n);
      for (var j = 0; j < p.l; j++) {
        final a = _sampleA(rho, i, j);
        final z = zHat[j];
        for (var c = 0; c < _n; c++) {
          t[c] = t[c] + _montgomeryReduce(a[c] * z[c]);
        }
      }
      final t1 = Int32List(_n);
      _unpack(publicKey, 32 + i * 320, 10, (c, v) => t1[c] = v << _d);
      _ntt(t1);
      for (var c = 0; c < _n; c++) {
        t[c] = _reduce32(t[c] - _montgomeryReduce(cHat[c] * t1[c]));
      }
      _invNttToMont(t);
      final hint = Uint8List(_n);
      for (var h = start; h < hintEnd[i]; h++) {
        hint[sig[hOff + h]] = 1;
      }
      start = hintEnd[i];
      hc.absorb(_pack(p._w1Bits,
          (c) => _useHint(_caddq(t[c]), hint[c] != 0, p.gamma2)));
    }
    final c2 = hc.squeeze(ct);
    var diff = 0;
    for (var i = 0; i < ct; i++) {
      diff |= c2[i] ^ sig[i];
    }
    return diff == 0;
  }
}
