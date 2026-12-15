import 'dart:typed_data';

import 'package:nfcsigner/src/pqc/mldsa.dart';
import 'package:pointycastle/digests/shake.dart';

/// Sinh khoá và **ký** ML-DSA (FIPS 204, bản tất định) — CHỈ để test, thay
/// cho S-USB Pro. Viết thẳng theo đặc tả, độc lập với bộ kiểm trong `lib/`;
/// không chống kênh kề nên không được dùng cho khoá thật.
class MlDsaTestSigner {
  static const _q = 8380417, _n = 256, _d = 13;

  final MlDsaParameterSet p;
  late final Uint8List publicKey;
  late final Uint8List _key, _tr;
  late final List<List<List<int>>> _a;
  late final List<List<int>> _s1, _s2, _t0;

  MlDsaTestSigner(this.p, Uint8List seed) {
    final h = _shake(256, [seed, [p.k, p.l]], 128);
    final rho = h.sublist(0, 32), rhoP = h.sublist(32, 96);
    _key = h.sublist(96);
    _a = [
      for (var r = 0; r < p.k; r++)
        [for (var s = 0; s < p.l; s++) _rejNtt(rho, r, s)]
    ];
    final s1 = [for (var r = 0; r < p.l; r++) _rejBounded(rhoP, r)];
    final s2 = [for (var r = 0; r < p.k; r++) _rejBounded(rhoP, p.l + r)];
    final as1 = _mulA(s1.map(_ntt).toList());
    final pk = BytesBuilder()..add(rho);
    final t0 = <List<int>>[];
    for (var i = 0; i < p.k; i++) {
      final low = List.filled(_n, 0), high = List.filled(_n, 0);
      for (var j = 0; j < _n; j++) {
        final t = (as1[i][j] + s2[i][j]) % _q;
        low[j] = _center(t, 1 << _d);
        high[j] = (t - low[j]) >> _d;
      }
      t0.add(low);
      pk.add(_pack(high, 10));
    }
    publicKey = pk.toBytes();
    _tr = _shake(256, [publicKey], 64);
    _s1 = s1.map(_ntt).toList();
    _s2 = s2.map(_ntt).toList();
    _t0 = t0.map(_ntt).toList();
  }

  Uint8List sign(List<int> message, {List<int> context = const []}) =>
      signMu(MlDsa.messageRepresentative(_tr, message, context: context));

  Uint8List signMu(Uint8List mu) {
    final beta = p.tau * p.eta, g1 = p.gamma1, g2 = p.gamma2;
    final zBits = g1 == 1 << 17 ? 18 : 20;
    final w1Bits = g2 == (_q - 1) ~/ 88 ? 6 : 4;
    final rhoPP = _shake(256, [_key, Uint8List(32), mu], 64);
    for (var kappa = 0;; kappa += p.l) {
      final y = [
        for (var r = 0; r < p.l; r++)
          _unpack(
                  _shake(256, [rhoPP, [(kappa + r) & 0xFF, (kappa + r) >> 8]], 32 * zBits),
                  zBits)
              .map((v) => g1 - v)
              .toList()
      ];
      final w = _mulA(y.map(_ntt).toList());
      final w1 = [for (final r in w) _pack(r.map((v) => _high(v)).toList(), w1Bits)];
      final cTilde = _shake(256, [mu, ...w1], p.lambda ~/ 4);
      final c = _ntt(_inBall(cTilde));

      List<int> times(List<int> s) =>
          _invNtt([for (var j = 0; j < _n; j++) c[j] * s[j] % _q]);
      final z = <List<int>>[];
      for (var i = 0; i < p.l; i++) {
        final cs = times(_s1[i]);
        z.add([for (var j = 0; j < _n; j++) _center((y[i][j] + cs[j]) % _q, _q)]);
      }
      if (_norm(z) >= g1 - beta) continue;

      final hints = <List<int>>[];
      var ok = true, count = 0;
      for (var i = 0; i < p.k && ok; i++) {
        final cs2 = times(_s2[i]), ct0 = times(_t0[i]);
        final row = <int>[];
        for (var j = 0; j < _n; j++) {
          final r = (w[i][j] - cs2[j]) % _q;
          if (_low(r).abs() >= g2 - beta || _center(ct0[j], _q).abs() >= g2) {
            ok = false;
            break;
          }
          if (_high(r) != _high((r + ct0[j]) % _q)) row.add(j);
        }
        count += row.length;
        hints.add(row);
      }
      if (!ok || count > p.omega) continue;

      final hint = Uint8List(p.omega + p.k);
      var at = 0;
      for (var i = 0; i < p.k; i++) {
        for (final j in hints[i]) {
          hint[at++] = j;
        }
        hint[p.omega + i] = at;
      }
      return (BytesBuilder()
            ..add(cTilde)
            ..add([for (final r in z) ..._pack(r.map((v) => g1 - v).toList(), zBits)])
            ..add(hint))
          .toBytes();
    }
  }

  // ─── Số học ───

  /// Đại diện trong (-m/2, m/2].
  static int _center(int v, int m) {
    final r = v % m;
    return r > m ~/ 2 ? r - m : r;
  }

  static int _norm(List<List<int>> v) =>
      v.expand((r) => r).fold(0, (m, x) => x.abs() > m ? x.abs() : m);

  int _low(int r) {
    final r0 = _center(r, 2 * p.gamma2);
    return r - r0 == _q - 1 ? r0 - 1 : r0;
  }

  int _high(int r) {
    final r0 = _center(r, 2 * p.gamma2);
    return r - r0 == _q - 1 ? 0 : (r - r0) ~/ (2 * p.gamma2);
  }

  static final List<int> _zetas = [
    for (var i = 0; i < _n; i++)
      BigInt.from(1753)
          .modPow(
              BigInt.parse(i.toRadixString(2).padLeft(8, '0').split('').reversed.join(),
                  radix: 2),
              BigInt.from(_q))
          .toInt()
  ];

  static List<int> _ntt(List<int> f) {
    final a = [for (final v in f) v % _q];
    var m = 0;
    for (var len = 128; len >= 1; len >>= 1) {
      for (var s = 0; s < _n; s += 2 * len) {
        final z = _zetas[++m];
        for (var j = s; j < s + len; j++) {
          final t = z * a[j + len] % _q;
          a[j + len] = (a[j] - t) % _q;
          a[j] = (a[j] + t) % _q;
        }
      }
    }
    return a;
  }

  static List<int> _invNtt(List<int> f) {
    final a = [...f];
    var m = _n;
    for (var len = 1; len < _n; len <<= 1) {
      for (var s = 0; s < _n; s += 2 * len) {
        final z = _q - _zetas[--m];
        for (var j = s; j < s + len; j++) {
          final t = a[j];
          a[j] = (t + a[j + len]) % _q;
          a[j + len] = z * ((t - a[j + len]) % _q) % _q;
        }
      }
    }
    return [for (final v in a) v * 8347681 % _q]; // 256^-1 mod q
  }

  List<List<int>> _mulA(List<List<int>> v) => [
        for (final row in _a)
          _invNtt([
            for (var j = 0; j < _n; j++)
              Iterable.generate(p.l).fold(0, (s, i) => (s + row[i][j] * v[i][j]) % _q)
          ])
      ];

  // ─── Lấy mẫu và đóng gói ───

  static Uint8List _shake(int bits, List<List<int>> parts, int n) {
    final d = SHAKEDigest(bits);
    for (final x in parts) {
      d.update(Uint8List.fromList(x), 0, x.length);
    }
    final out = Uint8List(n);
    d.doOutput(out, 0, n);
    return out;
  }

  static List<int> _rejNtt(Uint8List rho, int r, int s) {
    final b = _shake(128, [rho, [s, r]], 168 * 8);
    final out = <int>[];
    for (var i = 0; out.length < _n; i += 3) {
      final t = b[i] | b[i + 1] << 8 | (b[i + 2] & 0x7F) << 16;
      if (t < _q) out.add(t);
    }
    return out;
  }

  List<int> _rejBounded(Uint8List rho, int r) {
    final b = _shake(256, [rho, [r & 0xFF, r >> 8]], 136 * 8);
    final out = <int>[];
    for (var i = 0; out.length < _n; i++) {
      for (final v in [b[i] & 15, b[i] >> 4]) {
        if (out.length == _n) break;
        if (p.eta == 2 && v < 15) out.add(2 - v % 5);
        if (p.eta == 4 && v < 9) out.add(4 - v);
      }
    }
    return out;
  }

  List<int> _inBall(Uint8List seed) {
    final b = _shake(256, [seed], 136 * 8);
    final c = List.filled(_n, 0);
    var at = 8;
    for (var i = _n - p.tau, bit = 0; i < _n; i++, bit++) {
      while (b[at] > i) {
        at++;
      }
      final j = b[at++];
      c[i] = c[j];
      c[j] = (b[bit >> 3] >> (bit & 7)) & 1 == 1 ? -1 : 1;
    }
    return c;
  }

  static Uint8List _pack(List<int> v, int bits) {
    final out = Uint8List(32 * bits);
    for (var i = 0; i < _n * bits; i++) {
      out[i >> 3] |= ((v[i ~/ bits] >> (i % bits)) & 1) << (i & 7);
    }
    return out;
  }

  static List<int> _unpack(Uint8List b, int bits) {
    final out = List.filled(_n, 0);
    for (var i = 0; i < _n * bits; i++) {
      out[i ~/ bits] |= ((b[i >> 3] >> (i & 7)) & 1) << (i % bits);
    }
    return out;
  }
}
