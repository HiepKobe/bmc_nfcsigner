package com.bmc.nfcsigner.transport

import android.app.Activity
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.IsoDep
import android.os.Handler
import android.os.Looper
import com.bmc.nfcsigner.core.DebugLogger
import com.bmc.nfcsigner.core.Transceiver
import com.bmc.nfcsigner.nfc.NfcTransceiver
import com.bmc.nfcsigner.usb.UsbCardManager
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel.Result
import kotlinx.coroutines.runBlocking
import java.io.IOException
import java.util.UUID
import java.util.concurrent.Executors

/**
 * Transport APDU thô cho lớp Dart (OpenPgpCard).
 *
 * Lớp này chỉ mở kết nối, chuyển byte và đóng; mọi giao thức OpenPGP nằm ở
 * Dart. Mọi thao tác thẻ chạy tuần tự trên một luồng riêng: IsoDep và bulk
 * transfer đều chặn, và chạy chúng trên luồng chính là đứng giao diện.
 *
 * Hợp đồng kênh (khớp lib/src/openpgp/method_channel_transport.dart):
 *  - transportOpen {task?, prompt?}      → {handle, kind: "usb"|"nfc"}
 *  - transportTransmit {handle, apdu}    → ByteArray (data ‖ SW1 ‖ SW2)
 *  - transportClose {handle, message?}   → null
 */
class ApduTransportHost(
    private val nfcAdapter: () -> NfcAdapter?,
    private val activity: () -> Activity?,
    private val usbAttached: () -> Boolean,
    private val usbCardManager: () -> UsbCardManager?,
    /** Xin quyền đầu đọc USB nếu chưa có; gọi callback trên luồng chính. */
    private val ensureUsbPermission: (callback: (granted: Boolean) -> Unit) -> Unit,
    /** Lệnh APDU kiểu cũ (generateSignature, signPdf…) đang chạy. */
    private val legacyBusy: () -> Boolean,
    private val readerCallback: NfcAdapter.ReaderCallback,
    private val emitPrompt: (state: String, task: String) -> Unit,
) {
    private val logger = DebugLogger("ApduTransportHost")
    private val io = Executors.newSingleThreadExecutor { r -> Thread(r, "nfcsigner-apdu") }
    private val main = Handler(Looper.getMainLooper())

    @Volatile private var handle: String? = null
    @Volatile private var transceiver: Transceiver? = null
    @Volatile private var kind: String? = null
    @Volatile private var task: String = "unknown"

    /** Đang mở kết nối USB (xin quyền / power on): chưa có handle nhưng đã giữ thẻ. */
    @Volatile private var usbOpening = false

    /** Kết quả của transportOpen đang chờ chạm thẻ NFC (luồng chính ghi, luồng NFC đọc). */
    @Volatile private var pendingOpen: Result? = null

    private fun takePendingOpen(): Result? = synchronized(this) {
        val r = pendingOpen
        pendingOpen = null
        r
    }

    /** Trả `true` nếu lệnh thuộc về transport (đã xử lý). */
    fun handle(call: MethodCall, result: Result): Boolean {
        when (call.method) {
            "transportOpen" -> open(call, result)
            "transportTransmit" -> transmit(call, result)
            "transportClose" -> close(call, result)
            else -> return false
        }
        return true
    }

    /** Đang chờ chạm thẻ cho transportOpen. */
    val isAwaitingTag: Boolean get() = pendingOpen != null

    /** Có kết nối transport đang mở hoặc đang chờ thẻ: lệnh kiểu cũ phải chờ. */
    val isActive: Boolean get() = handle != null || pendingOpen != null || usbOpening

    private fun open(call: MethodCall, result: Result) {
        if (legacyBusy()) {
            result.error("BUSY", "Đang có một thao tác thẻ khác chưa hoàn tất.", null)
            return
        }
        // Một kết nối tại một thời điểm: mở mới thì đóng cũ (và xoá trạng thái
        // PIN của nó) trước.
        // Không tắt reader mode ở đây: lệnh tắt đi qua luồng chính và có thể
        // chạy SAU enableReaderMode của chính lần mở này.
        if (handle != null) io.execute { closeInternal(stopReader = false) }
        task = call.argument<String>("task") ?: "unknown"

        if (usbAttached()) {
            usbOpening = true
            try {
                ensureUsbPermission { granted ->
                    if (granted) {
                        openUsb(result)
                    } else {
                        usbOpening = false
                        result.error("USB_PERMISSION_DENIED",
                            "Người dùng từ chối quyền truy cập đầu đọc USB.", null)
                    }
                }
            } catch (e: Exception) {
                logger.debug("Xin quyền USB lỗi: ${e.message}")
                usbOpening = false
                result.error("COMMUNICATION_ERROR", "Không xin được quyền USB: ${e.message}", null)
            }
            return
        }

        val adapter = nfcAdapter()
        val act = activity()
        if (adapter == null || !adapter.isEnabled) {
            result.error("NFC_UNAVAILABLE", "Thiết bị không có NFC hoặc NFC đang tắt.", null)
            return
        }
        if (act == null) {
            result.error("NO_ACTIVITY", "Plugin không truy cập được Activity.", null)
            return
        }
        takePendingOpen()?.error("USER_CANCELED", "Đã thay bằng yêu cầu mới.", null)
        synchronized(this) { pendingOpen = result }
        try {
            adapter.enableReaderMode(
                act, readerCallback,
                NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_NFC_B or
                    NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK or NfcAdapter.FLAG_READER_NO_PLATFORM_SOUNDS,
                null
            )
        } catch (e: Exception) {
            logger.debug("Bật đầu đọc NFC lỗi: ${e.message}")
            takePendingOpen()?.error("COMMUNICATION_ERROR", "Không bật được đầu đọc NFC: ${e.message}", null)
            return
        }
        emitPrompt("waiting", task)
    }

    private fun openUsb(result: Result) {
        io.execute {
            try {
                val mgr = usbCardManager()
                    ?: throw IOException("Trình quản lý USB chưa sẵn sàng")
                if (!runBlocking { mgr.connect() }) {
                    throw IOException("Không kết nối được đầu đọc USB")
                }
                val t = mgr.currentTransceiver()
                    ?: throw IOException("Đầu đọc USB không có transceiver")
                val h = adopt(t, "usb")
                usbOpening = false
                main.post { result.success(mapOf("handle" to h, "kind" to "usb")) }
            } catch (e: Exception) {
                logger.debug("transportOpen USB lỗi: ${e.message}")
                try { usbCardManager()?.disconnect() } catch (_: Exception) {}
                usbOpening = false
                main.post { result.error("NO_CARD", e.message, null) }
            }
        }
    }

    /**
     * Gọi từ onTagDiscovered (luồng NFC). Trả `true` nếu thẻ dành cho
     * transportOpen đang chờ.
     */
    fun onTag(tag: Tag): Boolean {
        val result = takePendingOpen() ?: return false
        val iso = IsoDep.get(tag)
        if (iso == null) {
            main.post { result.error("TAG_NOT_SUPPORTED", "Thẻ không hỗ trợ ISO 7816.", null) }
            stopReaderMode()
            return true
        }
        io.execute {
            try {
                iso.connect()
                // Ký RSA-4096 trên thẻ mất 1–2 giây; 5 giây mặc định là sát.
                iso.timeout = 10_000
                val h = adopt(NfcTransceiver(iso), "nfc")
                main.post {
                    emitPrompt("reading", task)
                    result.success(mapOf("handle" to h, "kind" to "nfc"))
                }
            } catch (e: Exception) {
                stopReaderMode()
                main.post { result.error("COMMUNICATION_ERROR", "Không kết nối được thẻ: ${e.message}", null) }
            }
        }
        return true
    }

    /** Người dùng huỷ lời nhắc chạm thẻ. */
    fun cancelPendingOpen(): Boolean {
        val r = takePendingOpen() ?: return false
        stopReaderMode()
        r.error("USER_CANCELED", "Người dùng đã huỷ việc chạm thẻ.", null)
        return true
    }

    private fun adopt(t: Transceiver, k: String): String {
        val h = UUID.randomUUID().toString()
        transceiver = t
        kind = k
        handle = h
        return h
    }

    private fun transmit(call: MethodCall, result: Result) {
        val h = call.argument<String>("handle")
        val apdu = call.argument<ByteArray>("apdu")
        if (apdu == null) {
            result.error("INVALID_PARAMETERS", "Thiếu apdu.", null)
            return
        }
        io.execute {
            val t = transceiver
            if (h == null || h != handle || t == null) {
                main.post { result.error("TRANSPORT_CLOSED", "Kết nối thẻ đã đóng.", null) }
                return@execute
            }
            try {
                val r = t.transceive(apdu)
                val out = ByteArray(r.data.size + 2)
                System.arraycopy(r.data, 0, out, 0, r.data.size)
                out[out.size - 2] = r.sw1.toByte()
                out[out.size - 1] = r.sw2.toByte()
                main.post { result.success(out) }
            } catch (e: Exception) {
                // Thẻ rời khỏi trường NFC / rút USB: kết nối coi như đã chết.
                logger.debug("transmit lỗi: ${e.message}")
                closeInternal()
                main.post { result.error("COMMUNICATION_ERROR", "Mất kết nối với thẻ: ${e.message}", null) }
            } finally {
                // APDU có thể chứa PIN: xoá bản sao của native.
                apdu.fill(0)
            }
        }
    }

    private fun close(call: MethodCall, result: Result) {
        val h = call.argument<String>("handle")
        io.execute {
            if (h == null || h == handle) closeInternal()
            main.post { result.success(null) }
        }
    }

    /** Chạy trên luồng io. */
    private fun closeInternal(stopReader: Boolean = true) {
        val t = transceiver
        val k = kind
        transceiver = null
        handle = null
        kind = null
        if (t == null) return
        try {
            if (k == "usb") {
                // ICC Power Off trong disconnect() xoá trạng thái PIN đã xác thực.
                usbCardManager()?.disconnect()
            } else {
                t.disconnect()
            }
        } catch (e: Exception) {
            logger.debug("đóng transport lỗi (bỏ qua): ${e.message}")
        }
        if (k == "nfc" && stopReader) stopReaderMode()
    }

    private fun stopReaderMode() {
        main.post {
            activity()?.let { nfcAdapter()?.disableReaderMode(it) }
            emitPrompt("done", task)
        }
    }

    /** Plugin bị tách khỏi engine/activity. */
    fun shutdown() {
        takePendingOpen()?.error("USER_CANCELED", "Plugin đã bị tách.", null)
        io.execute { closeInternal() }
    }
}
