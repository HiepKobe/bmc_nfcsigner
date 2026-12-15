import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:nfcsigner/src/pqc/mldsa.dart';

Uint8List unhex(String s) {
  final out = Uint8List(s.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(s.substring(2 * i, 2 * i + 2), radix: 16);
  }
  return out;
}

void main() {
  final vectors = jsonDecode(
      File('test/pqc/vectors/sigVer.json').readAsStringSync()) as Map;

  test('kích thước khoá và chữ ký theo FIPS 204', () {
    expect(MlDsaParameterSet.mlDsa44.publicKeyLength, 1312);
    expect(MlDsaParameterSet.mlDsa44.signatureLength, 2420);
    expect(MlDsaParameterSet.mlDsa65.publicKeyLength, 1952);
    expect(MlDsaParameterSet.mlDsa65.signatureLength, 3309);
    expect(MlDsaParameterSet.mlDsa87.publicKeyLength, 2592);
    expect(MlDsaParameterSet.mlDsa87.signatureLength, 4627);
    expect(MlDsaParameterSet.fromId(87), MlDsaParameterSet.mlDsa87);
    expect(MlDsaParameterSet.fromId(1), isNull);
  });

  test('kiểm chữ ký khớp vector NIST ACVP (sigVer)', () {
    var n = 0, passed = 0;
    for (final g in vectors['testGroups'] as List) {
      final p = MlDsaParameterSet.values
          .firstWhere((e) => e.label == g['parameterSet']);
      for (final t in g['tests'] as List) {
        final pk = unhex(t['pk'] as String);
        final sig = unhex(t['signature'] as String);
        final bool ok;
        if (g['externalMu'] == true) {
          ok = MlDsa.verifyMu(p, pk, unhex(t['mu'] as String), sig);
        } else {
          ok = MlDsa.verify(p, pk, unhex(t['message'] as String), sig,
              context: unhex((t['context'] ?? '') as String));
        }
        expect(ok, t['testPassed'],
            reason: '${g['parameterSet']} tcId ${t['tcId']}');
        n++;
        if (ok) passed++;
      }
    }
    expect(n, greaterThan(30));
    expect(passed, greaterThan(10));
    expect(n - passed, greaterThan(10));
  });
}
