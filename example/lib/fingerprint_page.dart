import 'dart:convert';
import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:nfcsigner/nfcsigner.dart';
import 'package:open_filex/open_filex.dart';
import 'package:path_provider/path_provider.dart';

/// USB token vân tay (S-USB Pro, applet BMC `F0424D435047`): quản lý vân tay
/// và ký số (dữ liệu, PDF, XML) bằng vân tay qua [FingerprintToken].
///
/// - Người dùng: đăng ký / xoá vân tay (cần PIN), ký bằng vân tay; vân tay bị
///   khoá hoặc đầu đọc không có cảm biến thì ký bằng PIN.
/// - Quản trị (PIN quản trị): chế độ mở khoá, số lần thử, xoá mọi vân tay,
///   ghép cặp thẻ với S-USB đang cắm.
class FingerprintPage extends StatefulWidget {
  const FingerprintPage({super.key});

  @override
  State<FingerprintPage> createState() => _FingerprintPageState();
}

class _FingerprintPageState extends State<FingerprintPage> {
  final _pin = TextEditingController(text: '123456');
  final _adminPin = TextEditingController(text: '12345678');
  final _reader = TextEditingController();
  final _message = TextEditingController(text: 'Hợp đồng số 42 — S-USB Pro');

  FingerprintToken? _token;
  bool _busy = false;
  String? _prompt;
  final List<String> _log = [];
  FingerprintMode _mode = FingerprintMode.pinOrFinger;
  int _maxTries = 5;

  bool get _connected => _token != null && !_token!.isClosed;

  @override
  void dispose() {
    _token?.close();
    for (final c in [_pin, _adminPin, _reader, _message]) {
      c.dispose();
    }
    super.dispose();
  }

  void _add(String line) => setState(() => _log.insert(0, line));

  void _onPrompt(FingerprintPrompt p) {
    if (!mounted) return;
    setState(() => _prompt = p.message);
    _add('👆 ${p.message}');
  }

  /// Chạy [body]; báo lỗi theo [ServiceResult]. Trả `null` nếu lỗi.
  Future<T?> _run<T>(String what, Future<ServiceResult<T>> Function() body) async {
    setState(() {
      _busy = true;
      _prompt = null;
    });
    try {
      final r = await body();
      if (r.isSuccess) return r.data;
      final fp = r.fingerprintFailure;
      final sw = r.sw1 == null
          ? ''
          : ' (SW=${(r.sw1! << 8 | r.sw2!).toRadixString(16).toUpperCase()})';
      _add('✗ $what: ${r.message}${fp != null ? ' [${fp.name}]' : ''}$sw');
      if (fp == FingerprintFailure.notEnrolled && mounted) {
        await _offerEnrollment();
      } else if ((fp == FingerprintFailure.blocked || fp == FingerprintFailure.noSensor) &&
          mounted) {
        _add('ℹ Có thể ký bằng PIN (nút "… bằng PIN") — ký đúng PIN cũng mở khoá vân tay');
      }
      return null;
    } finally {
      if (mounted) {
        setState(() {
          _busy = false;
          _prompt = null;
        });
      }
    }
  }

  String? get _readerHint => _reader.text.trim().isEmpty ? null : _reader.text.trim();

  FingerprintToken _need() {
    final t = _token;
    if (t == null || t.isClosed) {
      throw StateError('Chưa kết nối — bấm "Kết nối"');
    }
    return t;
  }

  // ─── Kết nối ───

  Future<void> _connect() async {
    await _token?.close();
    _token = null;
    final t = await _run(
        'Kết nối',
        () => FingerprintToken.open(
            onFingerprint: _onPrompt, readerHint: _readerHint, task: CardTask.sign));
    if (t == null) return;
    setState(() {
      _token = t;
      _mode = t.status.mode;
      _maxTries = t.status.maxTries;
    });
    _add('✓ ${t.card.transport.description}: ${t.info}');
    _add('ℹ ${t.status}');
  }

  Future<void> _refresh() async {
    final st = await _run('Đọc trạng thái', () => _need().readStatus());
    if (st != null) _add('ℹ $st');
  }

  Future<void> _readCert() async {
    final der = await _run('Đọc chứng thư', () => _need().readCertificate());
    if (der == null) return;
    final pub = PublicKeyInfo.fromCertificate(der);
    _add('✓ Chứng thư khoá ký: ${der.length} byte, '
        '${pub.algorithm.name.toUpperCase()}-${pub.keySizeBits ?? '?'}');
  }

  // ─── Ký ───

  Future<void> _signData({bool withPin = false}) async {
    final digestInfo = CryptoUtils.createSha256DigestInfo(utf8.encode(_message.text));
    final t0 = DateTime.now();
    final r = await _run(withPin ? 'Ký bằng PIN' : 'Ký bằng vân tay',
        () => _need().sign(digestInfo, pin: withPin ? _pin.text : null));
    if (r == null) return;
    final ok = SignatureVerifier.verify(
        certificate: r.certificate, digestInfo: digestInfo, signature: r.signature);
    _add('${ok ? '✓' : '✗'} Đã ký bằng ${withPin ? 'PIN' : 'vân tay'} '
        '(${r.signature.length} byte, ${DateTime.now().difference(t0).inMilliseconds} ms, '
        '${ok ? 'khớp chứng thư' : 'KHÔNG khớp chứng thư'})');
  }

  Future<void> _signPdf({bool withPin = false}) async {
    final picked = await FilePicker.platform
        .pickFiles(type: FileType.custom, allowedExtensions: ['pdf'], withData: true);
    final bytes = picked?.files.single.bytes;
    if (bytes == null) return;
    final signed = await _run(
      withPin ? 'Ký PDF bằng PIN' : 'Ký PDF bằng vân tay',
      () => _need().signPdf(
        pdfBytes: bytes,
        reason: 'Ký duyệt bằng vân tay',
        location: 'Hà Nội',
        signatureConfig: PdfSignatureConfig(
          x: 200,
          y: 700,
          width: 300,
          height: 80,
          pageNumber: 1,
          signerName: 'Người ký (S-USB Pro)',
          signDate: DateTime.now(),
        ),
        pin: withPin ? _pin.text : null,
      ),
    );
    if (signed == null) return;
    final path = await _save('signed_fingerprint_${DateTime.now().millisecondsSinceEpoch}.pdf',
        signed);
    _add('✓ Đã ký PDF (${signed.length} byte): $path');
    await OpenFilex.open(path);
  }

  Future<void> _signXml() async {
    final picked = await FilePicker.platform
        .pickFiles(type: FileType.custom, allowedExtensions: ['xml'], withData: true);
    final bytes = picked?.files.single.bytes;
    if (bytes == null) return;
    final signed = await _run(
        'Ký XML bằng vân tay', () => _need().signXml(xmlContent: utf8.decode(bytes)));
    if (signed == null) return;
    final path = await _save(
        'signed_fingerprint_${DateTime.now().millisecondsSinceEpoch}.xml', utf8.encode(signed));
    _add('✓ Đã ký XML: $path');
  }

  Future<String> _save(String name, List<int> bytes) async {
    final dir = Platform.isAndroid
        ? (await getExternalStorageDirectory() ?? await getApplicationDocumentsDirectory())
        : await getApplicationDocumentsDirectory();
    final file = File('${dir.path}/$name');
    await file.writeAsBytes(bytes);
    return file.path;
  }

  // ─── Đăng ký / xoá ───

  Future<void> _offerEnrollment() async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Chưa đăng ký vân tay'),
        content: const Text('Đăng ký vân tay ngay bằng PIN đang nhập? '
            'Sau đó ký chỉ cần chạm cảm biến trên S-USB.'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Để sau')),
          FilledButton(onPressed: () => Navigator.pop(ctx, true), child: const Text('Đăng ký')),
        ],
      ),
    );
    if (ok == true) await _enroll();
  }

  Future<void> _enroll() async {
    final st = await _run('Đăng ký vân tay', () => _need().enroll(pin: _pin.text));
    if (st != null) _add('✓ Đã đăng ký vân tay: $st');
  }

  Future<void> _delete(int slot) async {
    final st = await _run(
        'Xoá vân tay', () => _need().deleteFingerprint(pin: _pin.text, slot: slot));
    if (st != null) _add('✓ Đã xoá vân tay: $st');
  }

  // ─── Quản trị ───

  Future<void> _setPolicy() async {
    final st = await _run(
        'Đặt chính sách',
        () => _need()
            .setPolicy(adminPin: _adminPin.text, mode: _mode, maxTries: _maxTries));
    if (st != null) _add('✓ Chính sách: $st');
  }

  Future<void> _deleteAll() async {
    final st = await _run(
        'Xoá mọi vân tay', () => _need().deleteAllFingerprints(adminPin: _adminPin.text));
    if (st != null) _add('✓ $st');
  }

  Future<void> _pair() async {
    final st = await _run(
        'Ghép cặp với S-USB', () => _need().pairWithDevice(adminPin: _adminPin.text));
    if (st != null) _add('✓ Đã ghép cặp với S-USB này: $st');
  }

  // ─── Giao diện ───

  @override
  Widget build(BuildContext context) {
    final fp = _connected ? _token!.status : null;
    final title = Theme.of(context).textTheme.titleMedium;
    return Scaffold(
      appBar: AppBar(title: const Text('USB token vân tay — S-USB Pro')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          if (_prompt != null)
            Card(
              color: Colors.blue.shade50,
              child: ListTile(
                leading: const Icon(Icons.fingerprint, size: 40, color: Colors.blue),
                title: Text(_prompt!, style: const TextStyle(fontSize: 18)),
                subtitle: const Text('Đang chờ cảm biến…'),
              ),
            ),
          Row(children: [
            Expanded(
              child: TextField(
                  controller: _pin,
                  obscureText: true,
                  decoration: const InputDecoration(labelText: 'PIN người dùng')),
            ),
            const SizedBox(width: 12),
            Expanded(
              child: TextField(
                  controller: _adminPin,
                  obscureText: true,
                  decoration: const InputDecoration(labelText: 'PIN quản trị')),
            ),
          ]),
          TextField(
            controller: _reader,
            decoration: const InputDecoration(
                labelText: 'Đầu đọc PC/SC (Windows/Linux, tuỳ chọn)', hintText: 'vd. S-USB'),
          ),
          const SizedBox(height: 12),
          Wrap(spacing: 8, runSpacing: 8, children: [
            FilledButton.icon(
                onPressed: _busy ? null : _connect,
                icon: const Icon(Icons.usb),
                label: Text(_connected ? 'Kết nối lại' : 'Kết nối')),
            OutlinedButton(
                onPressed: _busy || !_connected ? null : _refresh,
                child: const Text('Trạng thái')),
            OutlinedButton(
                onPressed: _busy || !_connected ? null : _readCert,
                child: const Text('Chứng thư')),
          ]),
          if (fp != null) ...[
            const SizedBox(height: 8),
            _statusCard(fp),
            const Divider(height: 32),
            Text('Ký số', style: title),
            TextField(
                controller: _message,
                decoration: const InputDecoration(labelText: 'Nội dung ký thử')),
            const SizedBox(height: 8),
            Wrap(spacing: 8, runSpacing: 8, children: [
              FilledButton.icon(
                  onPressed: _busy ? null : _signData,
                  icon: const Icon(Icons.fingerprint),
                  label: const Text('Ký dữ liệu bằng vân tay')),
              FilledButton.icon(
                  onPressed: _busy ? null : _signPdf,
                  icon: const Icon(Icons.picture_as_pdf),
                  label: const Text('Ký PDF bằng vân tay')),
              FilledButton.icon(
                  onPressed: _busy ? null : _signXml,
                  icon: const Icon(Icons.code),
                  label: const Text('Ký XML bằng vân tay')),
              FilledButton.tonalIcon(
                  onPressed: _busy ? null : () => _signData(withPin: true),
                  icon: const Icon(Icons.pin),
                  label: const Text('Ký dữ liệu bằng PIN')),
              FilledButton.tonalIcon(
                  onPressed: _busy ? null : () => _signPdf(withPin: true),
                  icon: const Icon(Icons.pin),
                  label: const Text('Ký PDF bằng PIN')),
            ]),
            const Divider(height: 32),
            Text('Vân tay (PIN người dùng)', style: title),
            const SizedBox(height: 8),
            Wrap(spacing: 8, runSpacing: 8, children: [
              OutlinedButton.icon(
                  onPressed: _busy ? null : _enroll,
                  icon: const Icon(Icons.add),
                  label: Text(fp.isEnrolled ? 'Đăng ký lại (thay ngón)' : 'Đăng ký vân tay')),
              for (final s in fp.enrolledSlots)
                OutlinedButton(
                    onPressed: _busy ? null : () => _delete(s),
                    child: Text(fp.slotCount <= 1 ? 'Xoá vân tay' : 'Xoá khe $s')),
            ]),
            const Divider(height: 32),
            Text('Quản trị (PIN quản trị)', style: title),
            Row(children: [
              Expanded(
                child: DropdownButtonFormField<FingerprintMode>(
                  key: ValueKey('mode-$_mode'),
                  initialValue: _mode,
                  decoration: const InputDecoration(labelText: 'Mở khoá bằng'),
                  items: const [
                    DropdownMenuItem(value: FingerprintMode.pinOnly, child: Text('Chỉ PIN')),
                    DropdownMenuItem(
                        value: FingerprintMode.pinOrFinger, child: Text('PIN hoặc vân tay')),
                    DropdownMenuItem(
                        value: FingerprintMode.fingerOnly, child: Text('Chỉ vân tay')),
                  ],
                  onChanged: _busy ? null : (v) => setState(() => _mode = v!),
                ),
              ),
              const SizedBox(width: 12),
              SizedBox(
                width: 120,
                child: DropdownButtonFormField<int>(
                  key: ValueKey('tries-$_maxTries'),
                  initialValue: _maxTries,
                  decoration: const InputDecoration(labelText: 'Số lần thử'),
                  items: [
                    for (var i = 1; i <= 15; i++) DropdownMenuItem(value: i, child: Text('$i'))
                  ],
                  onChanged: _busy ? null : (v) => setState(() => _maxTries = v!),
                ),
              ),
            ]),
            const SizedBox(height: 8),
            Wrap(spacing: 8, runSpacing: 8, children: [
              OutlinedButton(
                  onPressed: _busy ? null : _setPolicy,
                  child: const Text('Lưu chính sách (và mở khoá)')),
              OutlinedButton(
                  onPressed: _busy ? null : _deleteAll, child: const Text('Xoá mọi vân tay')),
              OutlinedButton(
                  onPressed: _busy ? null : _pair,
                  child: const Text('Ghép cặp với S-USB này')),
            ]),
          ],
          const Divider(height: 32),
          if (_busy && _prompt == null) const LinearProgressIndicator(),
          for (final l in _log)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 2),
              child: SelectableText(l, style: const TextStyle(fontFamily: 'monospace')),
            ),
        ],
      ),
    );
  }

  Widget _statusCard(FingerprintStatus fp) {
    final mode = switch (fp.mode) {
      FingerprintMode.pinOnly => 'chỉ PIN',
      FingerprintMode.pinOrFinger => 'PIN hoặc vân tay',
      FingerprintMode.fingerOnly => 'chỉ vân tay',
    };
    return Card(
      child: ListTile(
        leading:
            Icon(Icons.fingerprint, color: fp.canUseFinger ? Colors.green : Colors.grey),
        title: Text(fp.canUseFinger
            ? 'Sẵn sàng ký bằng vân tay'
            : !fp.paired
                ? 'Chưa ghép cặp với S-USB (quản trị: "Ghép cặp")'
                : !fp.isEnrolled
                    ? 'Chưa đăng ký vân tay'
                    : fp.isBlocked
                        ? 'Vân tay bị khoá — ký bằng PIN'
                        : 'Đang ở chế độ chỉ PIN'),
        subtitle: Text('Chế độ: $mode · '
            '${fp.isEnrolled ? 'đã đăng ký' : 'chưa đăng ký'} · '
            'còn ${fp.triesLeft}/${fp.maxTries} lần'),
      ),
    );
  }
}
