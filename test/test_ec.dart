import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:nfcsigner/nfcsigner.dart';

// Khóa/chứng thư EC tự ký chỉ dùng cho test (tạo bằng openssl).

/// Chứng thư P-256, khóa bí mật [_p256D].
const testEcP256CertB64 = 'MIIBozCCAUmgAwIBAgIUBxp8tbV2dD01/wMTFwMkwqImze4wCgYIKoZIzj0EAwIwJzETMBEGA1UEAwwKVHJhbiBUaGkgQzEQMA4GA1UECgwHVGVzdCBFQzAeFw0yNjEyMDgwODQ3NDVaFw0yNzAxMDcwODQ3NDVaMCcxEzARBgNVBAMMClRyYW4gVGhpIEMxEDAOBgNVBAoMB1Rlc3QgRUMwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASRJ0+YoklWNt0DJ+SdZPwK0ps/C9bCyL6Hob1HSH3/fS4p7+2QBokiaJcWtemUHPkqN4gSFLuD4pmr3u24NUoOo1MwUTAdBgNVHQ4EFgQUR1yuJX16XJd8ho62X7pqigVEyY8wHwYDVR0jBBgwFoAUR1yuJX16XJd8ho62X7pqigVEyY8wDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiAe1BLoLC6FbRojPxdPZUmbhIyr/ca/F4fTgC53tilYwAIhANUkTFgSH9gL0izDzLzF+5tdptpOz7/pcWOnMsXuV5CC';
final _p256D = BigInt.parse('07540c9b9b9a054f48e260900c600ab0e7cb67fd68991168007b02348ee8b7f6', radix: 16);

/// Chữ ký ECDSA (DER) của openssl trên SHA-256("abc") bằng khóa P-256 trên.
const testEcP256OpensslSigB64 = 'MEUCIQDbfGyHJQp7fd/h8qukDe9VkPSxwmM1K4LssZukQoHd6gIgB7o5iq/U8ytFB5AcKsW8+xSHrn/uA4kUJLHMcmc9Odo=';

/// Chứng thư P-384 và chữ ký ECDSA (DER) của openssl trên SHA-256("abc").
const testEcP384CertB64 = 'MIIBuzCCAUCgAwIBAgIUF2XPPpcCtyXSXLLcJ5CONogylIcwCgYIKoZIzj0EAwIwFDESMBAGA1UEAwwJUDM4NCB0ZXN0MB4XDTI2MTIwODA4NTIwOVoXDTM2MTIwNTA4NTIwOVowFDESMBAGA1UEAwwJUDM4NCB0ZXN0MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEHJEaifT5IR2JF7FufKDYKbCAzmbXMcbxHh4ejLad8ZaxbgnPv3HMkNfxLBHy8+664o3CBP6B6UdGim0FvAWG51ca0/GZVU+an4iuiQRmXPGyN+DNmW8qOdlsyg7xfk6Po1MwUTAdBgNVHQ4EFgQU/NBF7LzlZttton5YcKeXtqnyMNQwHwYDVR0jBBgwFoAU/NBF7LzlZttton5YcKeXtqnyMNQwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNpADBmAjEA88YAnd9MgtetVLzB5A+R3TX4R0xhusHvq1geDheV+WwhFy3uHzlDH2QxA8UM2G3MAjEA9LWSRf4BflKhAT3Wbgdx0mZl9xz2Eb/PdfCW20z73IbQ9VAbnaSrHwgTVlwXoDne';
const testEcP384OpensslSigB64 = 'MGUCMGs8Yzyigz9usjJXU8sOjo8UfFJqHNBTXuhnjwaj2Sv67amrTMSg2QI4viafg06tigIxAINhLmStuN9y1FHzdOHL5xd/YvBAXDJYpUcTUDIcZjXih6iBi6uQhRx5TNSzDuH3QA==';

/// Ký ECDSA P-256 trên hash trong [digestInfo], trả về r||s như token
/// PKCS#11 (CKM_ECDSA). k tất định từ (d, hash): chỉ dùng cho test.
Uint8List testEcdsaSign(Uint8List digestInfo) {
  final c = EcCurve.p256;
  final hash = digestInfo.sublist(digestInfo.length - 32);
  final e = _toBig(hash);
  final k = _toBig(sha256.convert([..._bytes(_p256D, 32), ...hash]).bytes) % (c.n - BigInt.one) +
      BigInt.one;
  final r = _mul(c, k, (c.gx, c.gy))!.$1 % c.n;
  final s = (k.modInverse(c.n) * (e + r * _p256D)) % c.n;
  return Uint8List.fromList([..._bytes(r, 32), ..._bytes(s, 32)]);
}

BigInt _toBig(List<int> b) => b.fold(BigInt.zero, (a, x) => (a << 8) | BigInt.from(x));

List<int> _bytes(BigInt v, int len) {
  final out = List<int>.filled(len, 0);
  for (var i = len - 1; i >= 0; i--) {
    out[i] = (v & BigInt.from(0xFF)).toInt();
    v >>= 8;
  }
  return out;
}

(BigInt, BigInt)? _add(EcCurve c, (BigInt, BigInt)? p, (BigInt, BigInt)? q) {
  if (p == null) return q;
  if (q == null) return p;
  final BigInt l;
  if (p.$1 == q.$1) {
    if ((p.$2 + q.$2) % c.p == BigInt.zero) return null;
    l = (BigInt.from(3) * p.$1 * p.$1 + c.a) * (BigInt.two * p.$2).modInverse(c.p) % c.p;
  } else {
    l = (q.$2 - p.$2) * ((q.$1 - p.$1) % c.p).modInverse(c.p) % c.p;
  }
  final x = (l * l - p.$1 - q.$1) % c.p;
  return (x, (l * (p.$1 - x) - p.$2) % c.p);
}

(BigInt, BigInt)? _mul(EcCurve c, BigInt k, (BigInt, BigInt) p) {
  (BigInt, BigInt)? r;
  (BigInt, BigInt)? a = p;
  for (; k > BigInt.zero; k >>= 1) {
    if (k.isOdd) r = _add(c, r, a);
    a = _add(c, a, a);
  }
  return r;
}

Uint8List b64(String s) => base64.decode(s);
