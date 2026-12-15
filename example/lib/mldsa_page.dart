import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:nfcsigner/nfcsigner.dart';
import 'package:open_filex/open_filex.dart';
import 'package:path_provider/path_provider.dart';

/// Thử chữ ký hậu lượng tử ML-DSA (FIPS 204) trên S-USB Pro.
///
/// - Applet PQC trong firmware ([PqcCard]): trạng thái, khoá công khai, ký
///   thông điệp bằng vân tay hoặc PIN, đăng ký ngón.
/// - Ký PDF: **lai** (RSA/ECC trên thẻ + ML-DSA, [PdfSigner.signWithSUsbPro])
///   và **thuần ML-DSA** theo RFC 9882 ([PdfSigner.signMlDsaWithSUsbPro], dùng
///   chứng thư X.509 của khoá ML-DSA đọc từ thiết bị hoặc chọn từ file).
/// - Kiểm chữ ký PDF ([PdfSignatureVerifier]) và đọc chứng thư
///   ([X509Certificate]).
class MlDsaPage extends StatefulWidget {
  const MlDsaPage({super.key});

  @override
  State<MlDsaPage> createState() => _MlDsaPageState();
}

class _MlDsaPageState extends State<MlDsaPage> {
  final _pin = TextEditingController(text: '123456');
  final _reader = TextEditingController();
  final _message = TextEditingController(text: 'Hợp đồng số 42 — S-USB Pro');
  final _context = TextEditingController();

  bool _busy = false;
  bool _usePin = false;
  String? _prompt;
  PqcStatus? _status;
  MlDsaPublicKey? _key;
  Uint8List? _pdf;
  String? _pdfName;
  X509Certificate? _mlDsaCert;
  final List<String> _log = [];

  @override
  void dispose() {
    for (final c in [_pin, _reader, _message, _context]) {
      c.dispose();
    }
    super.dispose();
  }

  String? get _readerHint => _reader.text.trim().isEmpty ? null : _reader.text.trim();
  String? get _pinOrNull => _usePin ? _pin.text : null;

  void _add(String line) => setState(() => _log.insert(0, line));

  void _onPrompt(FingerprintPrompt p) {
    if (!mounted) return;
    setState(() => _prompt = p.message);
    _add('👆 ${p.message}');
  }

  Future<void> _guard(String what, Future<void> Function() body) async {
    setState(() {
      _busy = true;
      _prompt = null;
    });
    try {
      await body();
    } on PgpCardException catch (e) {
      _add('✗ $what: ${e.message}'
          '${e.fingerprint != null ? ' [${e.fingerprint!.name}]' : ''}'
          '${e.sw != null ? ' (SW=${e.sw!.toRadixString(16).toUpperCase()})' : ''}');
    } catch (e) {
      _add('✗ $what: $e');
    } finally {
      if (mounted) {
        setState(() {
          _busy = false;
          _prompt = null;
        });
      }
    }
  }

  /// Mở applet PQC, chạy [body], rồi đóng.
  Future<T> _withPqc<T>(Future<T> Function(PqcCard card) body) async {
    final card = await PqcCard.connect(
        readerHint: _readerHint, onFingerprint: _onPrompt);
    try {
      return await body(card);
    } finally {
      await card.close();
    }
  }

  // ─── Applet PQC ───

  Future<void> _readStatus() => _guard('Đọc trạng thái', () async {
        await _withPqc((card) async {
          final st = await card.readStatus();
          final key = st.hasKey ? await card.getPublicKey() : null;
          setState(() {
            _status = st;
            _key = key;
          });
          _add('✓ $st');
          if (key != null) {
            _add('  Khoá công khai ${key.parameterSet.label}: '
                '${key.bytes.length} byte, keyId ${key.keyIdHex.substring(0, 16)}…');
          }
        });
      });

  Future<void> _signMessage() => _guard('Ký thông điệp', () async {
        final message = utf8.encode(_message.text);
        final ctx = utf8.encode(_context.text);
        await _withPqc((card) async {
          final key = await card.getPublicKey();
          final sw = Stopwatch()..start();
          final sig = _usePin
              ? await card.sign(message, pin: _pin.text, context: ctx)
              : await card.signWithFingerprint(message, context: ctx);
          sw.stop();
          _add('✓ ${key.parameterSet.label}: chữ ký ${sig.length} byte, '
              '${sw.elapsedMilliseconds} ms (gồm chờ chạm và tự kiểm)');
          _add('  Kiểm trên máy: '
              '${key.verify(message, sig, context: ctx) ? 'đúng' : 'SAI'}'
              ' · ${_hex(sig.sublist(0, 16))}…');
        });
      });

  Future<void> _enroll() => _guard('Đăng ký ngón tay', () async {
        await _withPqc((card) async {
          _add('Chạm cảm biến 5 lần (4 mẫu + 1 xác nhận), nhấc ngón giữa các lần.');
          final st = await card.enrollFingerprint(pin: _pin.text);
          setState(() => _status = st);
          _add('✓ Đã đăng ký ngón tay');
        });
      });

  Future<void> _saveSpki() => _guard('Lưu khoá công khai', () async {
        final MlDsaPublicKey key =
            _key ?? await _withPqc<MlDsaPublicKey>((c) => c.getPublicKey());
        final pem = '-----BEGIN PUBLIC KEY-----\n'
            '${base64.encode(key.spkiDer).replaceAllMapped(RegExp('.{64}'), (m) => '${m[0]}\n')}'
            '\n-----END PUBLIC KEY-----\n';
        final path = await _save('mldsa_public_key.pem', utf8.encode(pem));
        _add('✓ Đã lưu SubjectPublicKeyInfo: $path');
      });

  // ─── PDF ───

  Future<Uint8List?> _pick(List<String> extensions) async {
    final r = await FilePicker.platform.pickFiles(
        type: FileType.custom, allowedExtensions: extensions, withData: true);
    final f = r?.files.single;
    if (f == null) return null;
    return f.bytes ?? await File(f.path!).readAsBytes();
  }

  Future<void> _pickPdf() => _guard('Chọn PDF', () async {
        final r = await FilePicker.platform.pickFiles(
            type: FileType.custom, allowedExtensions: ['pdf'], withData: true);
        final f = r?.files.single;
        if (f == null) return;
        final bytes = f.bytes ?? await File(f.path!).readAsBytes();
        setState(() {
          _pdf = bytes;
          _pdfName = f.name;
        });
        _add('PDF: ${f.name} (${bytes.length} byte)');
        _reportSignatures(bytes);
      });

  Future<void> _pickCertificate() => _guard('Chọn chứng thư', () async {
        final bytes = await _pick(['cer', 'crt', 'pem', 'der']);
        if (bytes == null) return;
        final cert = X509Certificate.parse(bytes);
        if (!cert.isMlDsa) {
          _add('✗ Chứng thư "${cert.subjectCommonName}" không mang khoá ML-DSA');
          return;
        }
        setState(() => _mlDsaCert = cert);
        _describeCertificate(cert, 'từ file');
      });

  void _describeCertificate(X509Certificate cert, String from) {
    _add('Chứng thư ML-DSA ($from): ${cert.subjectCommonName} · '
        '${cert.mlDsaPublicKey!.parameterSet.label} · '
        'cấp bởi ${cert.issuerCommonName} · '
        'hết hạn ${cert.notAfter.toIso8601String().substring(0, 10)}'
        '${cert.isSelfIssued ? ' · tự ký ${cert.verifySignature(cert) ? 'đúng' : 'SAI'}' : ''}');
  }

  Future<void> _readDeviceCertificate() =>
      _guard('Đọc chứng thư trong thiết bị', () async {
        final der = await _withPqc((card) => card.readCertificate());
        if (der == null) {
          _add('Thiết bị chưa có chứng thư ML-DSA (nạp bằng công cụ cấp phát).');
          return;
        }
        final cert = X509Certificate(der);
        setState(() => _mlDsaCert = cert);
        _describeCertificate(cert, 'trong thiết bị');
      });

  PdfSignatureInfo get _info => const PdfSignatureInfo(
      reason: 'Ký duyệt (thử ML-DSA)',
      location: 'Hà Nội',
      appearance: PdfSignatureConfig(signerName: 'Người ký thử ML-DSA'));

  Future<void> _signPdfHybrid() => _guard('Ký PDF lai', () async {
        final pdf = _pdf;
        if (pdf == null) return _add('Chọn file PDF trước.');
        _add(_usePin
            ? 'Ký lai bằng PIN: khoá trên thẻ rồi khoá ML-DSA…'
            : 'Ký lai: chạm lần 1 cho khoá trên thẻ, lần 2 cho khoá ML-DSA…');
        final sw = Stopwatch()..start();
        final signed = await PdfSigner.signWithSUsbPro(
          pdf: pdf,
          pin: _pinOrNull,
          mlDsaCertificate: _mlDsaCert?.der,
          info: _info,
          readerHint: _readerHint,
          onFingerprint: _onPrompt,
        );
        _add('✓ Ký lai xong sau ${sw.elapsedMilliseconds} ms');
        await _finishPdf(signed, 'hybrid');
      });

  Future<void> _signPdfMlDsa() => _guard('Ký PDF thuần ML-DSA', () async {
        final pdf = _pdf;
        final cert = _mlDsaCert;
        if (pdf == null) return _add('Chọn file PDF trước.');
        if (cert == null) _add('Chưa chọn chứng thư: dùng chứng thư trong thiết bị.');
        final sw = Stopwatch()..start();
        final signed = await PdfSigner.signMlDsaWithSUsbPro(
          pdf: pdf,
          certificate: cert?.der,
          pin: _pinOrNull,
          info: _info,
          readerHint: _readerHint,
          onFingerprint: _onPrompt,
        );
        _add('✓ Ký thuần ML-DSA xong sau ${sw.elapsedMilliseconds} ms '
            '(Adobe Reader hiện chưa kiểm được loại chữ ký này)');
        await _finishPdf(signed, 'mldsa');
      });

  Future<void> _finishPdf(Uint8List signed, String tag) async {
    final base = (_pdfName ?? 'document.pdf').replaceAll(RegExp(r'\.pdf$', caseSensitive: false), '');
    final path = await _save('${base}_signed_$tag.pdf', signed);
    _add('  Đã lưu: $path');
    _reportSignatures(signed);
    setState(() {
      _pdf = signed;
      _pdfName = '${base}_signed_$tag.pdf';
    });
    await OpenFilex.open(path);
  }

  void _reportSignatures(Uint8List pdf) {
    final checks = PdfSignatureVerifier.verify(pdf);
    if (checks.isEmpty) {
      _add('  Tài liệu chưa có chữ ký.');
      return;
    }
    for (var i = 0; i < checks.length; i++) {
      final c = checks[i];
      final pq = switch (c.pqc) {
        PdfPqcStatus.valid => ' + ${c.mlDsaKey?.parameterSet.label} đúng (lai)',
        PdfPqcStatus.invalid => ' + ML-DSA SAI',
        PdfPqcStatus.stripped => ' + ML-DSA ĐÃ BỊ GỠ',
        PdfPqcStatus.absent => '',
      };
      _add('  Chữ ký ${i + 1}: ${c.signerCommonName ?? '?'} · ${c.algorithm ?? '?'} '
          '${c.signatureValid ? 'đúng' : 'SAI'}$pq · '
          '${c.coversWholeFile ? 'phủ cả file' : 'có nội dung thêm sau khi ký'}'
          '${c.postQuantumValid ? ' · an toàn hậu lượng tử' : ''}'
          '${c.error != null ? ' · ${c.error}' : ''}');
    }
  }

  Future<String> _save(String name, List<int> bytes) async {
    final dir = await getTemporaryDirectory();
    final path = '${dir.path}${Platform.pathSeparator}$name';
    await File(path).writeAsBytes(bytes);
    return path;
  }

  // ─── Giao diện ───

  @override
  Widget build(BuildContext context) {
    final st = _status;
    return Scaffold(
      appBar: AppBar(title: const Text('ML-DSA (hậu lượng tử) — S-USB Pro')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_prompt != null)
            Card(
              color: Colors.amber.shade100,
              child: ListTile(
                leading: const Icon(Icons.fingerprint, size: 36),
                title: Text(_prompt!),
              ),
            ),
          Card(
            child: ListTile(
              leading: Icon(Icons.enhanced_encryption,
                  color: st?.hasKey == true ? Colors.green : Colors.grey),
              title: Text(st == null
                  ? 'Chưa đọc trạng thái applet PQC'
                  : st.hasKey
                      ? 'Khoá ${st.parameterSet!.label} trong firmware'
                      : 'Thiết bị chưa có khoá ML-DSA (sinh bằng công cụ cấp phát)'),
              subtitle: st == null
                  ? null
                  : Text('Chế độ: ${switch (st.mode) {
                      FingerprintMode.pinOnly => 'chỉ PIN',
                      FingerprintMode.pinOrFinger => 'PIN hoặc vân tay',
                      FingerprintMode.fingerOnly => 'chỉ vân tay',
                    }} · ${st.isEnrolled ? 'đã đăng ký ngón' : 'chưa đăng ký ngón'} · '
                      'vân tay còn ${st.fingerprintTriesLeft}/${st.fingerprintMaxTries} · '
                      'PIN còn ${st.pinTriesLeft} · đã ký ${st.signatureCount}'),
            ),
          ),
          Row(children: [
            Expanded(
                child: TextField(
                    controller: _pin,
                    obscureText: true,
                    decoration: const InputDecoration(labelText: 'PIN người dùng'))),
            const SizedBox(width: 12),
            Expanded(
                child: TextField(
                    controller: _reader,
                    decoration: const InputDecoration(
                        labelText: 'Đầu đọc (chuỗi con, tuỳ chọn)'))),
          ]),
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            title: const Text('Mở khoá bằng PIN thay cho vân tay'),
            value: _usePin,
            onChanged: _busy ? null : (v) => setState(() => _usePin = v),
          ),
          Wrap(spacing: 8, runSpacing: 8, children: [
            FilledButton(
                onPressed: _busy ? null : _readStatus,
                child: const Text('Trạng thái & khoá công khai')),
            OutlinedButton(
                onPressed: _busy ? null : _saveSpki,
                child: const Text('Lưu khoá công khai (PEM)')),
            OutlinedButton(
                onPressed: _busy ? null : _enroll,
                child: const Text('Đăng ký ngón tay (cần PIN)')),
          ]),
          const Divider(height: 32),
          Text('Ký thông điệp', style: Theme.of(context).textTheme.titleMedium),
          TextField(
              controller: _message,
              decoration: const InputDecoration(labelText: 'Thông điệp')),
          TextField(
              controller: _context,
              decoration: const InputDecoration(
                  labelText: 'Context ML-DSA (tuỳ chọn, tối đa 255 byte)')),
          const SizedBox(height: 8),
          Align(
            alignment: Alignment.centerLeft,
            child: FilledButton.icon(
                onPressed: _busy ? null : _signMessage,
                icon: Icon(_usePin ? Icons.pin : Icons.fingerprint),
                label: Text(_usePin ? 'Ký ML-DSA bằng PIN' : 'Ký ML-DSA bằng vân tay')),
          ),
          const Divider(height: 32),
          Text('Ký PDF', style: Theme.of(context).textTheme.titleMedium),
          Text(_pdfName == null ? 'Chưa chọn file PDF' : 'File: $_pdfName'),
          Text(_mlDsaCert == null
              ? 'Chưa chọn chứng thư ML-DSA: sẽ dùng chứng thư trong thiết bị'
              : 'Chứng thư ML-DSA: ${_mlDsaCert!.subjectCommonName}'),
          const SizedBox(height: 8),
          Wrap(spacing: 8, runSpacing: 8, children: [
            OutlinedButton(
                onPressed: _busy ? null : _pickPdf,
                child: const Text('Chọn PDF (và kiểm chữ ký)')),
            OutlinedButton(
                onPressed: _busy ? null : _pickCertificate,
                child: const Text('Chọn chứng thư ML-DSA')),
            OutlinedButton(
                onPressed: _busy ? null : _readDeviceCertificate,
                child: const Text('Đọc chứng thư trong thiết bị')),
            FilledButton(
                onPressed: _busy ? null : _signPdfHybrid,
                child: const Text('Ký lai (RSA/ECC + ML-DSA)')),
            FilledButton.tonal(
                onPressed: _busy ? null : _signPdfMlDsa,
                child: const Text('Ký thuần ML-DSA (RFC 9882)')),
          ]),
          const Divider(height: 32),
          if (_busy && _prompt == null) const LinearProgressIndicator(),
          for (final l in _log)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 2),
              child: SelectableText(l,
                  style: const TextStyle(fontFamily: 'monospace')),
            ),
        ],
      ),
    );
  }

  static String _hex(List<int> b) =>
      b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();
}
