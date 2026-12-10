package com.bmc.nfcsigner.pdf

import android.content.Context
import com.bmc.nfcsigner.core.DebugLogger
import com.bmc.nfcsigner.core.CardOperationManager
import com.bmc.nfcsigner.models.SignatureConfig
import com.itextpdf.kernel.pdf.*
import com.itextpdf.kernel.utils.XmlProcessorCreator
import com.itextpdf.signatures.*
import com.itextpdf.kernel.geom.Rectangle
import com.itextpdf.io.image.ImageDataFactory
import com.itextpdf.kernel.font.PdfFontFactory
import com.itextpdf.io.font.PdfEncodings
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.Security
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.*

class PdfSigningHelper(private val context: Context) {

    companion object {
        /** ASN.1 DigestInfo prefix cho SHA-256 (RFC 8017 §9.2). */
        private val SHA256_DIGEST_INFO_PREFIX = byteArrayOf(
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01,
            0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
        )
    }

    private val logger = DebugLogger("PdfSignerHelper")

    init {
        // Ensure Bouncy Castle Provider is registered
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(BouncyCastleProvider())
        }

        // Fix iText 7.2.5 trên Android: thay thế DefaultSafeXmlParserFactory
        // vì Android's XML parser không hỗ trợ setXIncludeAware()
        XmlProcessorCreator.setXmlParserFactory(AndroidXmlParserFactory())
    }

    fun signPdf(
        pdfBytes: ByteArray,
        cardOperationManager: CardOperationManager,
        appletID: String,
        pin: String,
        keyIndex: Int,
        reason: String,
        location: String,
        signatureConfig: SignatureConfig
    ): ByteArray {
        logger.debug("Starting PDF signing process (${pdfBytes.size} bytes)")

        // Select applet and verify PIN
        if (!cardOperationManager.selectApplet(hexStringToByteArray(appletID))) {
            throw IllegalStateException("Cannot select applet")
        }

        val (pinVerified, triesLeft) = cardOperationManager.verifyPin(pin)
        if (!pinVerified) {
            throw PinVerificationException(triesLeft)
        }

        // Get certificate
        logger.debug("Getting certificate from card...")
        val certificateBytes = cardOperationManager.getCertificate("sig")
        if (certificateBytes.isEmpty()) {
            throw IllegalStateException("Empty certificate received from card")
        }
        logger.debug("Certificate received: ${certificateBytes.size} bytes")

        val certificate = parseCertificate(certificateBytes)
        val certificateChain = arrayOf(certificate)
        logger.debug("Certificate parsed: ${certificate.subjectDN}")

        // Prepare PDF signing — use try-finally to ensure reader is closed
        val reader = PdfReader(ByteArrayInputStream(pdfBytes))
        try {
            val signedPdfStream = ByteArrayOutputStream()
            val stampingProperties = StampingProperties()
            val signer = PdfSigner(reader, signedPdfStream, stampingProperties)

            // Configure signature appearance
            logger.debug("Configuring signature appearance...")
            configureSignatureAppearance(signer, signatureConfig, reason, location)

            // Create external signature
            val externalSignature = createExternalSignature(cardOperationManager, keyIndex)

            // Perform signing
            logger.debug("Calling signDetached...")
            signer.signDetached(
                BouncyCastleDigest(),
                externalSignature,
                certificateChain,
                null, null, null, 0,
                PdfSigner.CryptoStandard.CMS
            )

            logger.debug("PDF signing completed successfully (${signedPdfStream.size()} bytes)")
            return signedPdfStream.toByteArray()
        } catch (e: Exception) {
            logger.debug("PDF signing failed: ${e.message}")
            logger.debug("Stack trace: ${e.stackTraceToString()}")
            throw e
        } finally {
            try {
                reader.close()
            } catch (e: Exception) {
                logger.debug("Error closing PdfReader (non-fatal): ${e.message}")
            }
        }
    }

    private fun configureSignatureAppearance(
        signer: PdfSigner,
        config: SignatureConfig,
        reason: String,
        location: String
    ) {
        val pageRect = Rectangle(config.x, config.y, config.width, config.height)
        val appearance = signer.signatureAppearance

        appearance
            .setReason(reason)
            .setLocation(location)
            .setPageRect(pageRect)
            .setPageNumber(config.pageNumber)
            .setReuseAppearance(false)

        config.contact?.let { appearance.setContact(it) }

        // Configure visual appearance
        configureVisualAppearance(signer, appearance, config, location)
    }

    /**
     * Ảnh chữ ký bên trái, thông tin bên phải; cả hai căn giữa theo chiều dọc.
     * Mẫu "Chỉ hình ảnh": ảnh giữa khung. Không có ảnh: chỉ khối chữ, căn giữa
     * theo chiều dọc. Ảnh giữ tỉ lệ, vừa trong ô signatureImageWidth x
     * signatureImageHeight (phía Dart đã cắt viền trong suốt quanh nét ký).
     */
    private fun configureVisualAppearance(
        signer: com.itextpdf.signatures.PdfSigner,
        appearance: PdfSignatureAppearance,
        config: SignatureConfig,
        location:String
    ) {
        val n2 = appearance.layer2
        val canvas = com.itextpdf.kernel.pdf.canvas.PdfCanvas(n2, signer.document)

        val rect = appearance.pageRect
        val padding = 5f
        var textX = padding
        var imageOnly = false

        config.signatureImage?.let { imageBytes ->
            try {
                val imageData = ImageDataFactory.create(imageBytes)
                appearance.signatureGraphic = imageData
                imageOnly = config.imageOnly
                appearance.renderingMode = if (imageOnly)
                    PdfSignatureAppearance.RenderingMode.GRAPHIC
                else
                    PdfSignatureAppearance.RenderingMode.GRAPHIC_AND_DESCRIPTION

                // Giữ tỉ lệ ảnh, vừa trong ô ảnh và trong khung (như Dart / Windows).
                val boxW = config.signatureImageWidth
                    .coerceIn(1f, maxOf(1f, if (imageOnly) rect.width - 2 * padding else rect.width))
                val boxH = config.signatureImageHeight.coerceIn(1f, maxOf(1f, rect.height - 2 * padding))
                val ratio = minOf(boxW / imageData.width, boxH / imageData.height)
                val drawW = imageData.width * ratio
                val drawH = imageData.height * ratio
                val imgX = if (imageOnly) (rect.width - drawW) / 2f else padding
                val imgY = (rect.height - drawH) / 2f

                canvas.addImageWithTransformationMatrix(imageData, drawW, 0f, 0f, drawH, imgX, imgY)

                // Chữ bắt đầu ngay sau phần ảnh thật sự vẽ ra.
                textX = imgX + drawW + padding
            } catch (e: Exception) {
                logger.debug("Failed to set signature image: ${e.message}")
                appearance.renderingMode = PdfSignatureAppearance.RenderingMode.DESCRIPTION
            }
        } ?: run {
            appearance.renderingMode = PdfSignatureAppearance.RenderingMode.DESCRIPTION
        }

        if (!imageOnly) {
            val fontRegular = loadFont("fonts/Helvetica.ttf")
            val fontBold = loadFont("fonts/Helvetica-Bold.ttf")
            drawSignatureText(canvas, config, location, fontRegular, fontBold, rect, textX)
        }
        canvas.release()
    }

    private fun drawSignatureText(
        canvas: com.itextpdf.kernel.pdf.canvas.PdfCanvas,
        config: SignatureConfig,
        location: String,
        fontRegular: com.itextpdf.kernel.font.PdfFont,
        fontBold: com.itextpdf.kernel.font.PdfFont,
        rect: Rectangle,
        startX: Float
    ) {
        data class Line(val text: String, val font: com.itextpdf.kernel.font.PdfFont, val size: Float)

        // Cùng kiểu với ký HSM: tên (đậm 9), "Ngày:", "Email:", "Location:" (7).
        val maxWidth = rect.width - startX - 5f
        fun fit(text: String, font: com.itextpdf.kernel.font.PdfFont, size: Float): String {
            if (font.getWidth(text, size) <= maxWidth) return text
            var end = text.length
            while (end > 0 && font.getWidth(text.substring(0, end) + "…", size) > maxWidth) end--
            return if (end == 0) "" else text.substring(0, end) + "…"
        }
        fun line(text: String, font: com.itextpdf.kernel.font.PdfFont, size: Float) =
            Line(fit(text, font, size), font, size)

        val lines = buildList {
            config.signerName?.takeIf { it.isNotEmpty() }?.let { add(line(it, fontBold, 9f)) }
            // Không truyền ngày ký: dùng giờ hiện tại (như Dart / Windows).
            val date = config.signDate?.let { formatDate(it) }
                ?: SimpleDateFormat("dd/MM/yyyy HH:mm:ss", Locale.getDefault()).format(java.util.Date())
            add(line("Ngày: $date", fontRegular, 7f))
            config.contact?.takeIf { it.isNotEmpty() }?.let { add(line("Email: $it", fontRegular, 7f)) }
            add(line("Location: ${location.ifEmpty { "N/A" }}", fontRegular, 7f))
        }

        // Khoảng cách giữa hai đường chân chữ liên tiếp.
        val lineStep = 12f

        // Căn giữa theo chiều dọc phần chữ thật sự vẽ ra (khung bao glyph: dấu
        // chồng như "Ấ", chân chữ như "g"), không theo ascender/descender chung
        // của font — font chừa chỗ cho dấu và chân chữ nên khối chữ bị lệch lên.
        // top/bottom: đỉnh và đáy vùng chữ, tính từ đường chân chữ dòng đầu.
        var top = Float.NEGATIVE_INFINITY
        var bottom = Float.POSITIVE_INFINITY
        lines.forEachIndexed { i, l ->
            val (lineTop, lineBottom) = inkExtent(l.font, l.text, l.size)
            top = maxOf(top, lineTop - i * lineStep)
            bottom = minOf(bottom, lineBottom - i * lineStep)
        }
        var baseline = rect.height / 2f - (top + bottom) / 2f
        // Khối chữ cao hơn khung: giữ dòng đầu trong khung (như Dart / Windows).
        val maxBaseline = rect.height - 5f / 2f - top
        if (baseline > maxBaseline) baseline = maxBaseline

        for (line in lines) {
            canvas.beginText()
                .setFontAndSize(line.font, line.size)
                .moveText(startX.toDouble(), baseline.toDouble())
                .showText(line.text)
                .endText()
            baseline -= lineStep
        }
    }

    /**
     * Đỉnh và đáy (pt, tính từ đường chân chữ) phần [text] thật sự vẽ ra với
     * [font] cỡ [size], theo khung bao từng glyph. Glyph không có trong font:
     * dùng ascender/descender của font.
     */
    private fun inkExtent(
        font: com.itextpdf.kernel.font.PdfFont,
        text: String,
        size: Float
    ): Pair<Float, Float> {
        val metrics = font.fontProgram.fontMetrics
        var top = Int.MIN_VALUE
        var bottom = Int.MAX_VALUE
        var i = 0
        while (i < text.length) {
            val cp = text.codePointAt(i)
            i += Character.charCount(cp)
            if (Character.isWhitespace(cp)) continue
            val bbox = font.getGlyph(cp)?.bbox
            if (bbox == null) {
                top = maxOf(top, metrics.ascender)
                bottom = minOf(bottom, metrics.descender)
            } else if (bbox[1] != bbox[3]) {
                top = maxOf(top, bbox[3])
                bottom = minOf(bottom, bbox[1])
            }
        }
        if (top < bottom) {
            top = metrics.ascender
            bottom = metrics.descender
        }
        return top * size / 1000f to bottom * size / 1000f
    }

    private fun sha256DigestInfo(data: ByteArray): ByteArray {
        val hash = java.security.MessageDigest.getInstance("SHA-256").digest(data)
        return SHA256_DIGEST_INFO_PREFIX + hash
    }

    private fun createExternalSignature(
        cardOperationManager: CardOperationManager,
        keyIndex: Int
    ): IExternalSignature {
        return object : IExternalSignature {
            override fun getHashAlgorithm(): String = "SHA-256"
            override fun getEncryptionAlgorithm(): String = "RSA"

            /**
             * [message] là DER của signed attributes trong CMS (chứa hash của
             * phần PDF theo ByteRange). Đây mới là dữ liệu phải ký — hash do
             * phía gọi truyền vào (hash cả file PDF) không thể khớp với nó.
             * Thẻ ký PSO:CDS trên DigestInfo, nên băm SHA-256 rồi bọc DigestInfo.
             */
            override fun sign(message: ByteArray): ByteArray {
                val digestInfo = sha256DigestInfo(message)
                logger.debug("Signing CMS signed attributes (${message.size} bytes)")
                return cardOperationManager.generateSignature(digestInfo, keyIndex)
            }
        }
    }

    private fun parseCertificate(certificateBytes: ByteArray): X509Certificate {
        return try {
            val certificateFactory = CertificateFactory.getInstance("X.509", BouncyCastleProvider())
            certificateFactory.generateCertificate(ByteArrayInputStream(certificateBytes)) as X509Certificate
        } catch (e: Exception) {
            logger.debug("Bouncy Castle provider failed, trying system provider: ${e.message}")
            val certificateFactory = CertificateFactory.getInstance("X.509")
            certificateFactory.generateCertificate(ByteArrayInputStream(certificateBytes)) as X509Certificate
        }
    }

    private fun loadFont(path: String): com.itextpdf.kernel.font.PdfFont {
        val fontBytes = context.assets.open(path).use { it.readBytes() }
        return PdfFontFactory.createFont(
            fontBytes,
            PdfEncodings.IDENTITY_H,
            PdfFontFactory.EmbeddingStrategy.PREFER_EMBEDDED
        )
    }

    private fun formatDate(dateString: String): String {
        return try {
            val isoParser = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS", Locale.getDefault())
            val displayFormatter = SimpleDateFormat("dd/MM/yyyy HH:mm:ss", Locale.getDefault())
            val dateObject = isoParser.parse(dateString)
            displayFormatter.format(dateObject)
        } catch (e: Exception) {
            logger.debug("Date parsing error: ${e.message}")
            dateString
        }
    }

    private fun hexStringToByteArray(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "Must have an even length" }
        return hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    }
}
/** Sai PIN khi ký PDF — để lớp plugin trả về AUTH_ERROR thay vì lỗi chung. */
class PinVerificationException(val triesLeft: Int) :
    SecurityException("PIN verification failed. Tries left: $triesLeft")
