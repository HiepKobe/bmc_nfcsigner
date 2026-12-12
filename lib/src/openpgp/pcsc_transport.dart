import 'dart:async';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../../models/card_status.dart';
import 'apdu.dart';

/// Transport PC/SC qua `dart:ffi` — Windows (WinSCard) và Linux (pcsclite).
///
/// Không cần mã native của plugin: thư viện hệ thống được nạp trực tiếp. Mọi
/// lời gọi PC/SC chạy trên một isolate riêng vì chúng chặn (ký RSA-4096 mất
/// cả giây), và chặn isolate chính là đứng giao diện.
///
/// Thẻ được mở **độc quyền** nếu được, để không tiến trình nào khác chen lệnh
/// vào lúc PIN đang ở trạng thái đã xác thực. Nếu tiến trình khác đang giữ
/// thẻ (thường là `scdaemon` của GnuPG) thì lùi về chế độ chia sẻ. Khi đóng,
/// thẻ được reset để xoá trạng thái PIN.
class PcscTransport implements ApduTransport {
  final Isolate _isolate;
  final SendPort _commands;
  final ReceivePort _replies;
  final ReceivePort _exit;
  final Map<int, Completer<Object?>> _pending;
  final String readerName;

  /// `false` nếu phải lùi về chế độ chia sẻ vì tiến trình khác đang giữ thẻ.
  final bool exclusive;
  int _nextId = 1;
  bool _closed = false;

  PcscTransport._(this._isolate, this._commands, this._replies, this._exit,
      this._pending, this.readerName, this.exclusive);

  /// Mở thẻ trên đầu đọc phù hợp.
  ///
  /// [readerHint]: chuỗi con của tên đầu đọc muốn dùng. Không có thì ưu tiên
  /// đầu đọc có tên chứa `S-USB`, `AIO` hoặc `BMC`, rồi đến đầu đọc đầu tiên
  /// có thẻ.
  static Future<PcscTransport> open({String? readerHint}) async {
    final replies = ReceivePort();
    final exit = ReceivePort();
    final ready = Completer<SendPort>();
    final pending = <int, Completer<Object?>>{};

    replies.listen((msg) {
      if (msg is SendPort) {
        ready.complete(msg);
        return;
      }
      final list = msg as List;
      final c = pending.remove(list[0] as int);
      if (c == null) return;
      if (list[1] == true) {
        c.complete(list[2]);
      } else {
        c.completeError(_errorFrom(list[2] as int, list[3] as String));
      }
    });
    // Isolate chết giữa chừng thì mọi lời gọi đang chờ phải kết thúc bằng
    // lỗi, không được treo vĩnh viễn.
    exit.listen((_) {
      if (!ready.isCompleted) {
        ready.completeError(const PgpCardException(
            CardStatus.communicationError, 'Không khởi động được PC/SC'));
      }
      for (final c in pending.values) {
        c.completeError(const PgpCardException(
            CardStatus.communicationError, 'Tiến trình PC/SC đã dừng'));
      }
      pending.clear();
    });

    final isolate = await Isolate.spawn(_workerMain, replies.sendPort,
        onExit: exit.sendPort, debugName: 'nfcsigner-pcsc');
    try {
      final commands = await ready.future;
      final opening = Completer<Object?>();
      pending[0] = opening;
      commands.send([0, 'open', readerHint]);
      final r = (await opening.future) as List;
      return PcscTransport._(isolate, commands, replies, exit, pending,
          r[0] as String, r[1] as bool);
    } catch (_) {
      isolate.kill(priority: Isolate.immediate);
      replies.close();
      exit.close();
      rethrow;
    }
  }

  Future<Object?> _call(String op, [Object? arg]) {
    final id = _nextId++;
    final c = Completer<Object?>();
    _pending[id] = c;
    _commands.send([id, op, arg]);
    return c.future;
  }

  @override
  String get description => 'PC/SC: $readerName';

  @override
  bool get isContactless => false;

  @override
  Future<Uint8List> transmit(Uint8List apdu) async {
    if (_closed) {
      throw const PgpCardException(
          CardStatus.communicationError, 'Kết nối thẻ đã đóng');
    }
    return (await _call('transmit', apdu)) as Uint8List;
  }

  @override
  Future<void> close({String? message}) async {
    if (_closed) return;
    _closed = true;
    try {
      await _call('close').timeout(const Duration(seconds: 5));
    } catch (_) {
      // Thẻ đã rút hoặc dịch vụ PC/SC chết: không còn gì để dọn phía thẻ.
    } finally {
      _isolate.kill(priority: Isolate.immediate);
      _replies.close();
      _exit.close();
    }
  }

  static PgpCardException _errorFrom(int rc, String msg) {
    final status = switch (rc) {
      0x8010002E || 0x8010000C || 0x80100069 || 0x80100067 || 0x80100066 ||
      0x80100017 =>
        CardStatus.noCardFound,
      0x80100002 => CardStatus.userCanceled,
      _ => CardStatus.communicationError,
    };
    final hex = rc == 0 ? '' : ' (0x${rc.toRadixString(16).toUpperCase()})';
    return PgpCardException(status, '$msg$hex');
  }
}

// ═══════════════════════════════════════════════════════════════════
// Isolate làm việc — mọi lời gọi PC/SC nằm ở đây
// ═══════════════════════════════════════════════════════════════════

final class _IoRequest extends Struct {
  @UnsignedLong()
  external int dwProtocol;
  @UnsignedLong()
  external int cbPciLength;
}

// DWORD/LONG của PC/SC là `unsigned long`/`long`: 32 bit trên Windows, 64 bit
// trên Linux — đúng định nghĩa của UnsignedLong/Long trong dart:ffi.
// SCARDCONTEXT/SCARDHANDLE: ULONG_PTR trên Windows, long trên Linux → IntPtr.
typedef _EstablishN = Long Function(
    UnsignedLong, Pointer<Void>, Pointer<Void>, Pointer<IntPtr>);
typedef _EstablishD = int Function(
    int, Pointer<Void>, Pointer<Void>, Pointer<IntPtr>);
typedef _ReleaseN = Long Function(IntPtr);
typedef _ReleaseD = int Function(int);
typedef _ListN = Long Function(
    IntPtr, Pointer<Utf8>, Pointer<Uint8>, Pointer<UnsignedLong>);
typedef _ListD = int Function(
    int, Pointer<Utf8>, Pointer<Uint8>, Pointer<UnsignedLong>);
typedef _ConnectN = Long Function(IntPtr, Pointer<Utf8>, UnsignedLong,
    UnsignedLong, Pointer<IntPtr>, Pointer<UnsignedLong>);
typedef _ConnectD = int Function(
    int, Pointer<Utf8>, int, int, Pointer<IntPtr>, Pointer<UnsignedLong>);
typedef _TransmitN = Long Function(IntPtr, Pointer<_IoRequest>, Pointer<Uint8>,
    UnsignedLong, Pointer<_IoRequest>, Pointer<Uint8>, Pointer<UnsignedLong>);
typedef _TransmitD = int Function(int, Pointer<_IoRequest>, Pointer<Uint8>, int,
    Pointer<_IoRequest>, Pointer<Uint8>, Pointer<UnsignedLong>);
typedef _DisconnectN = Long Function(IntPtr, UnsignedLong);
typedef _DisconnectD = int Function(int, int);

class _PcscError implements Exception {
  final int rc;
  final String message;
  _PcscError(this.rc, this.message);
}

class _Pcsc {
  static const _scopeUser = 0;
  static const _scopeSystem = 2;
  static const _shareExclusive = 1;
  static const _shareShared = 2;
  static const _protocolT0T1 = 3;
  static const _resetCard = 1;
  static const _leaveCard = 0;
  static const _eSharingViolation = 0x8010000B;
  static const _eInsufficientBuffer = 0x80100008;
  static const _eNoReaders = 0x8010002E;
  static const _eNoService = 0x8010001D;

  late final _EstablishD establish;
  late final _ReleaseD release;
  late final _ListD listReaders;
  late final _ConnectD connect;
  late final _TransmitD transmitFn;
  late final _DisconnectD disconnect;

  int context = 0;
  int card = 0;
  int protocol = 0;

  _Pcsc() {
    final DynamicLibrary lib;
    final String suffix;
    if (Platform.isWindows) {
      lib = DynamicLibrary.open('winscard.dll');
      suffix = 'A'; // WinSCard chỉ xuất bản A/W cho hàm có chuỗi.
    } else if (Platform.isLinux) {
      lib = _openFirst(['libpcsclite.so.1', 'libpcsclite.so']);
      suffix = '';
    } else {
      throw _PcscError(0, 'PC/SC qua FFI chỉ hỗ trợ Windows và Linux');
    }
    establish = lib.lookupFunction<_EstablishN, _EstablishD>('SCardEstablishContext');
    release = lib.lookupFunction<_ReleaseN, _ReleaseD>('SCardReleaseContext');
    listReaders = lib.lookupFunction<_ListN, _ListD>('SCardListReaders$suffix');
    connect = lib.lookupFunction<_ConnectN, _ConnectD>('SCardConnect$suffix');
    transmitFn = lib.lookupFunction<_TransmitN, _TransmitD>('SCardTransmit');
    disconnect = lib.lookupFunction<_DisconnectN, _DisconnectD>('SCardDisconnect');
  }

  static DynamicLibrary _openFirst(List<String> names) {
    for (final n in names) {
      try {
        return DynamicLibrary.open(n);
      } catch (_) {}
    }
    throw _PcscError(0,
        'Không nạp được pcsclite — cài gói libpcsclite1 và bật dịch vụ pcscd');
  }

  /// Mã lỗi PC/SC luôn là giá trị 32 bit; `long` 64 bit trên Linux thì dương,
  /// `long` 32 bit trên Windows thì âm. Chuẩn hoá về một dạng.
  static int _rc(int v) => v & 0xFFFFFFFF;

  void _check(int raw, String what) {
    final rc = _rc(raw);
    if (rc != 0) throw _PcscError(rc, what);
  }

  (String, bool) open(String? hint) {
    final pCtx = calloc<IntPtr>();
    try {
      _check(
          establish(Platform.isWindows ? _scopeUser : _scopeSystem, nullptr,
              nullptr, pCtx),
          'Không mở được dịch vụ PC/SC');
      context = pCtx.value;
    } on _PcscError catch (e) {
      if (e.rc == _eNoService) {
        throw _PcscError(e.rc, Platform.isWindows
            ? 'Dịch vụ Smart Card của Windows không chạy'
            : 'Dịch vụ pcscd không chạy (sudo systemctl start pcscd)');
      }
      rethrow;
    } finally {
      calloc.free(pCtx);
    }

    final readers = _readers();
    if (readers.isEmpty) throw _PcscError(_eNoReaders, 'Không có đầu đọc thẻ');

    int score(String name) {
      final n = name.toLowerCase();
      if (hint != null && n.contains(hint.toLowerCase())) return 0;
      if (n.contains('s-usb') || n.contains('aio') || n.contains('bmc')) return 1;
      return 2;
    }

    final ordered = [...readers]..sort((a, b) => score(a) - score(b));
    if (hint != null && score(ordered.first) != 0) {
      throw _PcscError(_eNoReaders, 'Không thấy đầu đọc khớp "$hint"');
    }

    _PcscError? last;
    for (final r in ordered) {
      try {
        final exclusive = _connect(r);
        return (r, exclusive);
      } on _PcscError catch (e) {
        last = e;
      }
    }
    throw _PcscError(last?.rc ?? 0x8010000C,
        'Không đầu đọc nào có thẻ trả lời: ${last?.message ?? ''}');
  }

  List<String> _readers() {
    final pLen = calloc<UnsignedLong>();
    try {
      final rc = _rc(listReaders(context, nullptr, nullptr, pLen));
      if (rc == _eNoReaders) return const [];
      _check(rc, 'Không liệt kê được đầu đọc');
      final buf = calloc<Uint8>(pLen.value);
      try {
        _check(listReaders(context, nullptr, buf, pLen),
            'Không liệt kê được đầu đọc');
        final bytes = buf.asTypedList(pLen.value);
        final names = <String>[];
        var start = 0;
        for (var i = 0; i < bytes.length; i++) {
          if (bytes[i] == 0) {
            if (i > start) {
              names.add(String.fromCharCodes(bytes.sublist(start, i)));
            }
            start = i + 1;
          }
        }
        return names;
      } finally {
        calloc.free(buf);
      }
    } finally {
      calloc.free(pLen);
    }
  }

  bool _connect(String reader) {
    final name = reader.toNativeUtf8();
    final pCard = calloc<IntPtr>();
    final pProto = calloc<UnsignedLong>();
    try {
      var exclusive = true;
      var rc = _rc(connect(
          context, name, _shareExclusive, _protocolT0T1, pCard, pProto));
      if (rc == _eSharingViolation) {
        exclusive = false;
        rc = _rc(
            connect(context, name, _shareShared, _protocolT0T1, pCard, pProto));
      }
      if (rc == _eSharingViolation) {
        throw _PcscError(rc,
            'Thẻ đang bị ứng dụng khác giữ độc quyền (ví dụ gpg scdaemon: '
            'chạy "gpgconf --kill scdaemon")');
      }
      _check(rc, 'Không kết nối được thẻ trên "$reader"');
      card = pCard.value;
      protocol = pProto.value;
      return exclusive;
    } finally {
      calloc.free(name);
      calloc.free(pCard);
      calloc.free(pProto);
    }
  }

  Uint8List transmit(Uint8List apdu) {
    final pci = calloc<_IoRequest>()
      ..ref.dwProtocol = protocol
      ..ref.cbPciLength = sizeOf<_IoRequest>();
    final send = calloc<Uint8>(apdu.length);
    const recvCap = 4096;
    var recv = calloc<Uint8>(recvCap);
    final pLen = calloc<UnsignedLong>()..value = recvCap;
    try {
      send.asTypedList(apdu.length).setAll(0, apdu);
      var rc = _rc(transmitFn(card, pci, send, apdu.length, nullptr, recv, pLen));
      if (rc == _eInsufficientBuffer) {
        calloc.free(recv);
        recv = calloc<Uint8>(65538);
        pLen.value = 65538;
        rc = _rc(transmitFn(card, pci, send, apdu.length, nullptr, recv, pLen));
      }
      _check(rc, 'Gửi lệnh tới thẻ thất bại');
      return Uint8List.fromList(recv.asTypedList(pLen.value));
    } finally {
      // Bộ đệm có thể chứa PIN hoặc khoá vừa giải: xoá trước khi trả bộ nhớ.
      send.asTypedList(apdu.length).fillRange(0, apdu.length, 0);
      calloc.free(send);
      calloc.free(recv);
      calloc.free(pci);
      calloc.free(pLen);
    }
  }

  void close() {
    if (card != 0) {
      // RESET xoá trạng thái PIN đã xác thực trên thẻ; nếu đầu đọc từ chối
      // thì vẫn phải nhả thẻ.
      if (_rc(disconnect(card, _resetCard)) != 0) disconnect(card, _leaveCard);
      card = 0;
    }
    if (context != 0) {
      release(context);
      context = 0;
    }
  }
}

void _workerMain(SendPort toMain) {
  final inbox = ReceivePort();
  toMain.send(inbox.sendPort);
  _Pcsc? pcsc;

  inbox.listen((msg) {
    final list = msg as List;
    final id = list[0] as int;
    final op = list[1] as String;
    try {
      switch (op) {
        case 'open':
          pcsc = _Pcsc();
          final (reader, exclusive) = pcsc!.open(list[2] as String?);
          toMain.send([id, true, [reader, exclusive]]);
        case 'transmit':
          final p = pcsc;
          if (p == null) throw _PcscError(0, 'Chưa mở thẻ');
          final apdu = list[2] as Uint8List;
          final out = p.transmit(apdu);
          apdu.fillRange(0, apdu.length, 0);
          toMain.send([id, true, out]);
        case 'close':
          pcsc?.close();
          pcsc = null;
          toMain.send([id, true, null]);
          inbox.close();
      }
    } on _PcscError catch (e) {
      if (op == 'open') pcsc?.close();
      toMain.send([id, false, e.rc, e.message]);
    } catch (e) {
      if (op == 'open') pcsc?.close();
      toMain.send([id, false, 0, '$e']);
    }
  });
}
