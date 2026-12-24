package com.example.digitalsignapp

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas as AndroidCanvas
import android.graphics.Color as AndroidColor
import android.graphics.Paint
import android.graphics.Path as AndroidPath
import android.graphics.Rect
import android.graphics.RectF
import android.graphics.pdf.PdfDocument
import android.graphics.pdf.PdfRenderer
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import kotlin.math.ceil
import kotlin.math.max
import kotlin.math.roundToInt

// ==========================================
// 0. 1-MONTH LICENSE & ADMIN LOCK MANAGER
// ==========================================
object LicenseManager {
    private const val PREFS_NAME = "digisign_license_prefs"
    private const val KEY_EXPIRY = "exp_ts"
    private const val KEY_LAST_SEEN = "last_seen_ts"
    private const val KEY_CYCLE = "cycle_cnt"
    private const val KEY_TAMPERED = "time_tampered"

    // YAHAN APNA SECRET ADMIN PIN AUR SALT BADAL SAKTE HAIN
    const val MASTER_ADMIN_PIN = "778899"
    private const val SECRET_SALT = "DigitalSignPro#2027_SecretKey"
    private const val ONE_MONTH_MS = 30L * 24L * 60L * 60L * 1000L

    data class LicenseStatus(
        val isActive: Boolean,
        val daysLeft: Int,
        val requestCode: String,
        val isTampered: Boolean
    )

    private fun sha256SixDigits(input: String): String {
        val bytes = MessageDigest.getInstance("SHA-256").digest(input.toByteArray())
        val raw = ((bytes[0].toInt() and 0xFF) shl 24) or
                ((bytes[1].toInt() and 0xFF) shl 16) or
                ((bytes[2].toInt() and 0xFF) shl 8) or
                (bytes[3].toInt() and 0xFF)
        val positive = raw and 0x7FFFFFFF
        return ((positive % 900000) + 100000).toString()
    }

    @SuppressLint("HardwareIds")
    private fun getDeviceId(context: Context): String {
        return Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
            ?: "UNKNOWN_DEVICE"
    }

    fun checkStatus(context: Context): LicenseStatus {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val now = System.currentTimeMillis()

        if (!prefs.contains(KEY_EXPIRY)) {
            prefs.edit()
                .putLong(KEY_EXPIRY, now + ONE_MONTH_MS)
                .putLong(KEY_LAST_SEEN, now)
                .putInt(KEY_CYCLE, 1)
                .putBoolean(KEY_TAMPERED, false)
                .apply()
        }

        val lastSeen = prefs.getLong(KEY_LAST_SEEN, now)
        var tampered = prefs.getBoolean(KEY_TAMPERED, false)

        if (now + 3600_000L < lastSeen) {
            tampered = true
            prefs.edit().putBoolean(KEY_TAMPERED, true).apply()
        } else if (now > lastSeen) {
            prefs.edit().putLong(KEY_LAST_SEEN, now).apply()
        }

        val expiry = prefs.getLong(KEY_EXPIRY, 0L)
        val cycle = prefs.getInt(KEY_CYCLE, 1)
        val remainingMs = expiry - now
        val isActive = !tampered && remainingMs > 0L
        val daysLeft = if (isActive) ceil(remainingMs / (24.0 * 60.0 * 60.0 * 1000.0)).toInt() else 0

        val reqCode = sha256SixDigits("${getDeviceId(context)}:$cycle")
        return LicenseStatus(isActive, daysLeft, reqCode, tampered)
    }

    fun generateUnlockCode(requestCode: String): String {
        return sha256SixDigits("${requestCode.trim()}:$SECRET_SALT")
    }

    fun tryUnlock(context: Context, enteredCode: String): Boolean {
        val status = checkStatus(context)
        val expected = generateUnlockCode(status.requestCode)
        if (enteredCode.trim() == expected) {
            renewForOneMonth(context)
            return true
        }
        return false
    }

    fun renewForOneMonth(context: Context) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val now = System.currentTimeMillis()
        val nextCycle = prefs.getInt(KEY_CYCLE, 1) + 1
        prefs.edit()
            .putLong(KEY_EXPIRY, now + ONE_MONTH_MS)
            .putLong(KEY_LAST_SEEN, now)
            .putInt(KEY_CYCLE, nextCycle)
            .putBoolean(KEY_TAMPERED, false)
            .apply()
    }

    fun forceExpireForTest(context: Context) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit()
            .putLong(KEY_EXPIRY, System.currentTimeMillis() - 1000L)
            .apply()
    }
}

// ==========================================
// 1. BIOMETRIC LOCK HELPER
// ==========================================
object BiometricHelper {
    fun authenticate(
        activity: FragmentActivity,
        title: String = "Identity Verify Karein",
        subtitle: String = "Digital Signature lagane ke liye Fingerprint ya PIN dalein",
        onSuccess: () -> Unit,
        onError: (String) -> Unit
    ) {
        val authenticators = BIOMETRIC_STRONG or DEVICE_CREDENTIAL
        val biometricManager = BiometricManager.from(activity)

        when (biometricManager.canAuthenticate(authenticators)) {
            BiometricManager.BIOMETRIC_SUCCESS -> {
                val executor = ContextCompat.getMainExecutor(activity)
                val biometricPrompt = BiometricPrompt(
                    activity,
                    executor,
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            super.onAuthenticationSucceeded(result)
                            onSuccess()
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            super.onAuthenticationError(errorCode, errString)
                            onError("Authentication cancelled/failed: $errString")
                        }
                    }
                )

                val promptInfo = BiometricPrompt.PromptInfo.Builder()
                    .setTitle(title)
                    .setSubtitle(subtitle)
                    .setAllowedAuthenticators(authenticators)
                    .build()

                biometricPrompt.authenticate(promptInfo)
            }

            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> {
                onError("Phone me Fingerprint ya Screen Lock (PIN/Pattern) set nahi hai.")
            }

            else -> {
                onError("Is device me Biometric/Device Lock supported nahi hai.")
            }
        }
    }
}

// ==========================================
// 2. CRYPTOGRAPHIC SIGNATURE HELPER
// ==========================================
object CryptoSignatureHelper {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "MyDigitalSignatureKey"
    private const val SIGN_ALGORITHM = "SHA256withRSA"

    private fun ensureKeyPairExists() {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!keyStore.containsAlias(KEY_ALIAS)) {
            val keyPairGenerator = KeyPairGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_RSA,
                ANDROID_KEYSTORE
            )
            val parameterSpec = KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
            ).run {
                setDigests(KeyProperties.DIGEST_SHA256)
                setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
                setKeySize(2048)
                build()
            }
            keyPairGenerator.initialize(parameterSpec)
            keyPairGenerator.generateKeyPair()
        }
    }

    private fun getPrivateKey(): PrivateKey {
        ensureKeyPairExists()
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        return keyStore.getKey(KEY_ALIAS, null) as PrivateKey
    }

    private fun getPublicKey(): PublicKey {
        ensureKeyPairExists()
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        return keyStore.getCertificate(KEY_ALIAS).publicKey
    }

    fun signFile(context: Context, fileUri: Uri): ByteArray {
        val signature = Signature.getInstance(SIGN_ALGORITHM)
        signature.initSign(getPrivateKey())

        context.contentResolver.openInputStream(fileUri)?.use { inputStream ->
            val buffer = ByteArray(8192)
            var bytesRead: Int
            while (inputStream.read(buffer).also { bytesRead = it } != -1) {
                signature.update(buffer, 0, bytesRead)
            }
        } ?: throw IllegalStateException("File read nahi ho paayi.")

        return signature.sign()
    }

    fun verifyFile(context: Context, fileUri: Uri, sigFileUri: Uri): Boolean {
        val signatureBytes = context.contentResolver.openInputStream(sigFileUri)?.use {
            it.readBytes()
        } ?: throw IllegalStateException("Signature file read nahi ho paayi.")

        val signature = Signature.getInstance(SIGN_ALGORITHM)
        signature.initVerify(getPublicKey())

        context.contentResolver.openInputStream(fileUri)?.use { inputStream ->
            val buffer = ByteArray(8192)
            var bytesRead: Int
            while (inputStream.read(buffer).also { bytesRead = it } != -1) {
                signature.update(buffer, 0, bytesRead)
            }
        } ?: throw IllegalStateException("File read nahi ho paayi.")

        return signature.verify(signatureBytes)
    }
}

// ==========================================
// 3. VISUAL PDF & IMAGE SIGNATURE HELPER
// ==========================================
data class DrawnStroke(
    val points: List<Offset>,
    val color: Color,
    val strokeWidth: Float
)

object VisualSignatureHelper {

    fun strokesToBitmap(
        strokes: List<DrawnStroke>,
        canvasWidth: Int,
        canvasHeight: Int,
        targetWidth: Int = 800
    ): Bitmap? {
        if (strokes.isEmpty() || canvasWidth <= 0 || canvasHeight <= 0) return null

        val scale = targetWidth.toFloat() / canvasWidth.toFloat()
        val targetHeight = max(1, (canvasHeight * scale).roundToInt())

        val bitmap = Bitmap.createBitmap(targetWidth, targetHeight, Bitmap.Config.ARGB_8888)
        val canvas = AndroidCanvas(bitmap)
        canvas.drawColor(AndroidColor.TRANSPARENT)

        strokes.forEach { stroke ->
            if (stroke.points.isEmpty()) return@forEach
            val paint = Paint().apply {
                color = stroke.color.toArgb()
                strokeWidth = stroke.strokeWidth * scale
                style = Paint.Style.STROKE
                strokeCap = Paint.Cap.ROUND
                strokeJoin = Paint.Join.ROUND
                isAntiAlias = true
            }

            val path = AndroidPath()
            val first = stroke.points.first()
            path.moveTo(first.x * scale, first.y * scale)
            for (i in 1 until stroke.points.size) {
                val p = stroke.points[i]
                path.lineTo(p.x * scale, p.y * scale)
            }
            if (stroke.points.size == 1) {
                canvas.drawPoint(first.x * scale, first.y * scale, paint)
            } else {
                canvas.drawPath(path, paint)
            }
        }
        return bitmap
    }

    fun getPdfPageCount(context: Context, pdfUri: Uri): Int {
        context.contentResolver.openFileDescriptor(pdfUri, "r")?.use { pfd ->
            PdfRenderer(pfd).use { renderer ->
                return renderer.pageCount
            }
        }
        return 0
    }

    fun renderPdfPage(context: Context, pdfUri: Uri, pageIndex: Int): Bitmap? {
        context.contentResolver.openFileDescriptor(pdfUri, "r")?.use { pfd ->
            PdfRenderer(pfd).use { renderer ->
                if (pageIndex < 0 || pageIndex >= renderer.pageCount) return null
                renderer.openPage(pageIndex).use { page ->
                    val scale = 2
                    val bitmap = Bitmap.createBitmap(
                        page.width * scale,
                        page.height * scale,
                        Bitmap.Config.ARGB_8888
                    )
                    AndroidCanvas(bitmap).drawColor(AndroidColor.WHITE)
                    page.render(bitmap, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
                    return bitmap
                }
            }
        }
        return null
    }

    fun loadScaledImage(context: Context, imageUri: Uri, maxDim: Int = 2048): Bitmap? {
        val options = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        context.contentResolver.openInputStream(imageUri)?.use {
            BitmapFactory.decodeStream(it, null, options)
        }

        var sampleSize = 1
        while (options.outWidth / sampleSize > maxDim || options.outHeight / sampleSize > maxDim) {
            sampleSize *= 2
        }

        val decodeOptions = BitmapFactory.Options().apply { inSampleSize = sampleSize }
        return context.contentResolver.openInputStream(imageUri)?.use {
            BitmapFactory.decodeStream(it, null, decodeOptions)
        }
    }

    fun signAndSavePdf(
        context: Context,
        sourcePdfUri: Uri,
        outputPdfUri: Uri,
        sigBitmap: Bitmap,
        targetPageIndex: Int,
        centerXNorm: Float,
        centerYNorm: Float,
        widthNorm: Float
    ) {
        val pfd = context.contentResolver.openFileDescriptor(sourcePdfUri, "r")
            ?: throw IllegalStateException("Source PDF open nahi ho paayi.")

        val pdfDocument = PdfDocument()
        pfd.use {
            PdfRenderer(it).use { renderer ->
                for (i in 0 until renderer.pageCount) {
                    renderer.openPage(i).use { srcPage ->
                        val pageWidth = srcPage.width
                        val pageHeight = srcPage.height

                        val renderScale = 2
                        val pageBitmap = Bitmap.createBitmap(
                            pageWidth * renderScale,
                            pageHeight * renderScale,
                            Bitmap.Config.ARGB_8888
                        )
                        AndroidCanvas(pageBitmap).drawColor(AndroidColor.WHITE)
                        srcPage.render(
                            pageBitmap,
                            null,
                            null,
                            PdfRenderer.Page.RENDER_MODE_FOR_PRINT
                        )

                        val pageInfo = PdfDocument.PageInfo.Builder(pageWidth, pageHeight, i + 1).create()
                        val outPage = pdfDocument.startPage(pageInfo)

                        outPage.canvas.drawBitmap(
                            pageBitmap,
                            null,
                            Rect(0, 0, pageWidth, pageHeight),
                            null
                        )
                        pageBitmap.recycle()

                        if (i == targetPageIndex) {
                            val destWidth = pageWidth * widthNorm
                            val destHeight = destWidth * (sigBitmap.height.toFloat() / sigBitmap.width.toFloat())
                            val left = pageWidth * centerXNorm - destWidth / 2f
                            val top = pageHeight * centerYNorm - destHeight / 2f
                            outPage.canvas.drawBitmap(
                                sigBitmap,
                                null,
                                RectF(left, top, left + destWidth, top + destHeight),
                                Paint(Paint.FILTER_BITMAP_FLAG)
                            )
                        }

                        pdfDocument.finishPage(outPage)
                    }
                }
            }
        }

        context.contentResolver.openOutputStream(outputPdfUri)?.use { outStream ->
            pdfDocument.writeTo(outStream)
        } ?: throw IllegalStateException("Signed PDF save nahi ho paayi.")

        pdfDocument.close()
    }

    fun signAndSaveImage(
        context: Context,
        sourceImageUri: Uri,
        outputImageUri: Uri,
        sigBitmap: Bitmap,
        centerXNorm: Float,
        centerYNorm: Float,
        widthNorm: Float
    ) {
        val original = loadScaledImage(context, sourceImageUri, maxDim = 3000)
            ?: throw IllegalStateException("Image load nahi ho paayi.")

        val mutableBitmap = original.copy(Bitmap.Config.ARGB_8888, true)
        if (original !== mutableBitmap) original.recycle()

        val canvas = AndroidCanvas(mutableBitmap)
        val destWidth = mutableBitmap.width * widthNorm
        val destHeight = destWidth * (sigBitmap.height.toFloat() / sigBitmap.width.toFloat())
        val left = mutableBitmap.width * centerXNorm - destWidth / 2f
        val top = mutableBitmap.height * centerYNorm - destHeight / 2f

        canvas.drawBitmap(
            sigBitmap,
            null,
            RectF(left, top, left + destWidth, top + destHeight),
            Paint(Paint.FILTER_BITMAP_FLAG)
        )

        context.contentResolver.openOutputStream(outputImageUri)?.use { outStream ->
            mutableBitmap.compress(Bitmap.CompressFormat.PNG, 100, outStream)
        } ?: throw IllegalStateException("Signed Image save nahi ho paayi.")

        mutableBitmap.recycle()
    }
}

// ==========================================
// 4. MAIN ACTIVITY & APP UI
// ==========================================
class MainActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    DigitalSignatureApp(activity = this)
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DigitalSignatureApp(activity: FragmentActivity) {
    val context = LocalContext.current
    var licenseStatus by remember { mutableStateOf(LicenseManager.checkStatus(context)) }
    var titleTapCount by remember { mutableIntStateOf(0) }
    var showAdminDialog by remember { mutableStateOf(false) }

    var selectedTab by remember { mutableIntStateOf(0) }
    val tabs = listOf("Draw Sign", "PDF / Photo", "Any File (.sig)")
    var savedSignatureBitmap by remember { mutableStateOf<Bitmap?>(null) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column(
                        modifier = Modifier.clickable {
                            titleTapCount++
                            if (titleTapCount >= 5) {
                                titleTapCount = 0
                                showAdminDialog = true
                            }
                        }
                    ) {
                        Text("Digital Signature Pro", fontSize = 18.sp)
                        Text(
                            text = if (licenseStatus.isActive)
                                "Valid: ${licenseStatus.daysLeft} days left"
                            else
                                "License Expired (Locked)",
                            fontSize = 11.sp,
                            color = if (licenseStatus.isActive) Color(0xFF1B5E20) else Color.Red
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.primaryContainer
                )
            )
        }
    ) { padding ->
        Box(modifier = Modifier.padding(padding).fillMaxSize()) {
            if (!licenseStatus.isActive) {
                LicenseLockScreen(
                    status = licenseStatus,
                    onUnlocked = {
                        licenseStatus = LicenseManager.checkStatus(context)
                    }
                )
            } else {
                Column(modifier = Modifier.fillMaxSize()) {
                    TabRow(selectedTabIndex = selectedTab) {
                        tabs.forEachIndexed { index, title ->
                            Tab(
                                selected = selectedTab == index,
                                onClick = { selectedTab = index },
                                text = { Text(title, maxLines = 1, fontSize = 13.sp) }
                            )
                        }
                    }

                    when (selectedTab) {
                        0 -> SignaturePadTab(
                            onSignatureReady = { bitmap -> savedSignatureBitmap = bitmap },
                            onGoToVisualSign = { selectedTab = 1 }
                        )

                        1 -> VisualSignTab(
                            activity = activity,
                            signatureBitmap = savedSignatureBitmap,
                            onNeedSignature = { selectedTab = 0 }
                        )

                        2 -> CryptoSignTab(activity = activity)
                    }
                }
            }
        }
    }

    if (showAdminDialog) {
        AdminGeneratorDialog(
            onDismiss = { showAdminDialog = false },
            onStatusChanged = {
                licenseStatus = LicenseManager.checkStatus(context)
            }
        )
    }
}

@Composable
fun LicenseLockScreen(
    status: LicenseManager.LicenseStatus,
    onUnlocked: () -> Unit
) {
    val context = LocalContext.current
    var enteredCode by remember { mutableStateOf("") }
    var errorMsg by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp)
            .verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Text("🔒 App Locked", fontSize = 26.sp, fontWeight = FontWeight.Bold, color = Color(0xFFB71C1C))
        Spacer(modifier = Modifier.height(10.dp))
        Text(
            text = if (status.isTampered)
                "Phone ki Date/Time badalne ki wajah se security lock lag gaya hai."
            else
                "Aapki 1 Month (30 Days) ki validity khatam ho gayi hai.",
            textAlign = TextAlign.Center,
            fontSize = 15.sp
        )
        Spacer(modifier = Modifier.height(18.dp))

        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(16.dp).fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Text("Aapka Request Code:", fontSize = 13.sp)
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = status.requestCode,
                    fontSize = 28.sp,
                    fontWeight = FontWeight.ExtraBold,
                    letterSpacing = 4.sp,
                    color = MaterialTheme.colorScheme.primary
                )
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    "Agle 1 mahine ke liye kholne hetu ye code Developer ko bhejein.",
                    fontSize = 12.sp,
                    textAlign = TextAlign.Center
                )
            }
        }

        Spacer(modifier = Modifier.height(18.dp))

        OutlinedTextField(
            value = enteredCode,
            onValueChange = { enteredCode = it },
            label = { Text("6-Digit Unlock Code Dalein") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )

        if (errorMsg.isNotEmpty()) {
            Spacer(modifier = Modifier.height(8.dp))
            Text(errorMsg, color = Color.Red, fontSize = 13.sp)
        }

        Spacer(modifier = Modifier.height(16.dp))

        Button(
            onClick = {
                if (LicenseManager.tryUnlock(context, enteredCode)) {
                    Toast.makeText(context, "App agle 30 dino ke liye unlock ho gaya!", Toast.LENGTH_LONG).show()
                    onUnlocked()
                } else {
                    errorMsg = "Galat Unlock Code! Sahi code dalein."
                }
            },
            modifier = Modifier.fillMaxWidth()
        ) {
            Text("Unlock for 1 Month")
        }
    }
}

@Composable
fun AdminGeneratorDialog(
    onDismiss: () -> Unit,
    onStatusChanged: () -> Unit
) {
    val context = LocalContext.current
    var pinInput by remember { mutableStateOf("") }
    var isAdminUnlocked by remember { mutableStateOf(false) }
    var pinError by remember { mutableStateOf("") }

    var customerReqCode by remember { mutableStateOf("") }
    var generatedUnlockCode by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Admin Panel (Only Owner)") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                if (!isAdminUnlocked) {
                    OutlinedTextField(
                        value = pinInput,
                        onValueChange = { pinInput = it },
                        label = { Text("Master Admin PIN") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true
                    )
                    if (pinError.isNotEmpty()) {
                        Text(pinError, color = Color.Red, fontSize = 12.sp)
                    }
                    Button(
                        onClick = {
                            if (pinInput == LicenseManager.MASTER_ADMIN_PIN) {
                                isAdminUnlocked = true
                                pinError = ""
                            } else {
                                pinError = "Galat Admin PIN!"
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Verify Owner") }
                } else {
                    Text("Kisi bhi phone ka Unlock Code banayein:", fontWeight = FontWeight.Medium)
                    OutlinedTextField(
                        value = customerReqCode,
                        onValueChange = {
                            customerReqCode = it
                            generatedUnlockCode = if (it.trim().length >= 6)
                                LicenseManager.generateUnlockCode(it)
                            else ""
                        },
                        label = { Text("Customer Request Code") },
                        singleLine = true
                    )
                    if (generatedUnlockCode.isNotEmpty()) {
                        Text(
                            "Unlock Code: $generatedUnlockCode",
                            fontSize = 20.sp,
                            fontWeight = FontWeight.Bold,
                            color = Color(0xFF107C10)
                        )
                    }
                    HorizontalDivider()
                    OutlinedButton(
                        onClick = {
                            LicenseManager.renewForOneMonth(context)
                            onStatusChanged()
                            Toast.makeText(context, "Is phone ko +30 days mil gaye!", Toast.LENGTH_SHORT).show()
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Renew This Phone (+30 Days)") }

                    OutlinedButton(
                        onClick = {
                            LicenseManager.forceExpireForTest(context)
                            onStatusChanged()
                            onDismiss()
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Test Lock Screen Now") }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("Close") }
        }
    )
}

@Composable
fun SignaturePadTab(
    onSignatureReady: (Bitmap?) -> Unit,
    onGoToVisualSign: () -> Unit
) {
    val context = LocalContext.current
    var strokes by remember { mutableStateOf(listOf<DrawnStroke>()) }
    var currentPoints by remember { mutableStateOf(listOf<Offset>()) }
    var selectedColor by remember { mutableStateOf(Color.Black) }
    var strokeWidth by remember { mutableFloatStateOf(8f) }
    var canvasSize by remember { mutableStateOf(IntSize.Zero) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("Apna Signature Draw Karein", fontWeight = FontWeight.Bold, fontSize = 18.sp)
        Text(
            "Niche box me ungli se sign karein. Isse aap PDF aur Photo par laga payenge.",
            fontSize = 13.sp,
            color = Color.Gray
        )

        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text("Ink:", fontWeight = FontWeight.Medium)
            listOf(Color.Black, Color(0xFF0D47A1), Color(0xFFB71C1C)).forEach { color ->
                Box(
                    modifier = Modifier
                        .size(32.dp)
                        .clip(CircleShape)
                        .background(color)
                        .border(
                            width = if (selectedColor == color) 3.dp else 1.dp,
                            color = if (selectedColor == color) Color.Green else Color.Gray,
                            shape = CircleShape
                        )
                        .clickable { selectedColor = color }
                )
            }
            Spacer(modifier = Modifier.width(8.dp))
            Text("Size:", fontWeight = FontWeight.Medium)
            Slider(
                value = strokeWidth,
                onValueChange = { strokeWidth = it },
                valueRange = 4f..18f,
                modifier = Modifier.weight(1f)
            )
        }

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(280.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(Color.White)
                .border(2.dp, MaterialTheme.colorScheme.primary, RoundedCornerShape(12.dp))
                .onSizeChanged { canvasSize = it }
                .pointerInput(selectedColor, strokeWidth) {
                    detectDragGestures(
                        onDragStart = { offset -> currentPoints = listOf(offset) },
                        onDrag = { change, _ ->
                            change.consume()
                            currentPoints = currentPoints + change.position
                        },
                        onDragEnd = {
                            if (currentPoints.isNotEmpty()) {
                                val updated = strokes + DrawnStroke(
                                    points = currentPoints,
                                    color = selectedColor,
                                    strokeWidth = strokeWidth
                                )
                                strokes = updated
                                currentPoints = emptyList()
                                onSignatureReady(
                                    VisualSignatureHelper.strokesToBitmap(
                                        updated,
                                        canvasSize.width,
                                        canvasSize.height
                                    )
                                )
                            }
                        }
                    )
                }
        ) {
            Canvas(modifier = Modifier.fillMaxSize()) {
                val drawStroke: (List<Offset>, Color, Float) -> Unit = { pts, clr, width ->
                    if (pts.size == 1) {
                        drawCircle(color = clr, radius = width / 2f, center = pts.first())
                    } else if (pts.size > 1) {
                        val path = Path().apply {
                            moveTo(pts.first().x, pts.first().y)
                            for (i in 1 until pts.size) lineTo(pts[i].x, pts[i].y)
                        }
                        drawPath(
                            path = path,
                            color = clr,
                            style = Stroke(width = width, cap = StrokeCap.Round, join = StrokeJoin.Round)
                        )
                    }
                }
                strokes.forEach { drawStroke(it.points, it.color, it.strokeWidth) }
                drawStroke(currentPoints, selectedColor, strokeWidth)
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            OutlinedButton(
                onClick = {
                    if (strokes.isNotEmpty()) {
                        val updated = strokes.dropLast(1)
                        strokes = updated
                        onSignatureReady(
                            VisualSignatureHelper.strokesToBitmap(updated, canvasSize.width, canvasSize.height)
                        )
                    }
                },
                modifier = Modifier.weight(1f)
            ) { Text("Undo") }

            OutlinedButton(
                onClick = {
                    strokes = emptyList()
                    currentPoints = emptyList()
                    onSignatureReady(null)
                },
                modifier = Modifier.weight(1f)
            ) { Text("Clear") }
        }

        Button(
            onClick = {
                if (strokes.isEmpty()) {
                    Toast.makeText(context, "Pehle upar box me sign draw karein!", Toast.LENGTH_SHORT).show()
                } else {
                    onSignatureReady(
                        VisualSignatureHelper.strokesToBitmap(strokes, canvasSize.width, canvasSize.height)
                    )
                    onGoToVisualSign()
                }
            },
            modifier = Modifier.fillMaxWidth()
        ) {
            Text("Use This Sign on PDF / Photo ->")
        }
    }
}

@Composable
fun VisualSignTab(
    activity: FragmentActivity,
    signatureBitmap: Bitmap?,
    onNeedSignature: () -> Unit
) {
    val context = LocalContext.current
    val density = LocalDensity.current
    val scope = rememberCoroutineScope()

    var docUri by remember { mutableStateOf<Uri?>(null) }
    var docName by remember { mutableStateOf("Koi PDF ya Photo select nahi hai") }
    var isPdf by remember { mutableStateOf(false) }

    var pageCount by remember { mutableIntStateOf(0) }
    var currentPage by remember { mutableIntStateOf(0) }
    var previewBitmap by remember { mutableStateOf<Bitmap?>(null) }

    var sigCenterX by remember { mutableFloatStateOf(0.75f) }
    var sigCenterY by remember { mutableFloatStateOf(0.85f) }
    var sigWidthNorm by remember { mutableFloatStateOf(0.28f) }
    var previewBoxSize by remember { mutableStateOf(IntSize.Zero) }

    var isProcessing by remember { mutableStateOf(false) }
    var statusMsg by remember { mutableStateOf("") }

    fun loadPreview(uri: Uri, pdfFlag: Boolean, pageIdx: Int) {
        scope.launch {
            isProcessing = true
            try {
                val bmp = withContext(Dispatchers.IO) {
                    if (pdfFlag) VisualSignatureHelper.renderPdfPage(context, uri, pageIdx)
                    else VisualSignatureHelper.loadScaledImage(context, uri, maxDim = 1600)
                }
                previewBitmap = bmp
            } catch (e: Exception) {
                statusMsg = "Preview error: ${e.localizedMessage}"
            } finally {
                isProcessing = false
            }
        }
    }

    val docPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            docUri = uri
            docName = getFileName(context, uri)
            val mime = context.contentResolver.getType(uri) ?: ""
            val pdfFlag = mime.contains("pdf", ignoreCase = true) || docName.endsWith(".pdf", true)
            isPdf = pdfFlag
            currentPage = 0
            statusMsg = ""

            scope.launch {
                pageCount = if (pdfFlag) {
                    withContext(Dispatchers.IO) { VisualSignatureHelper.getPdfPageCount(context, uri) }
                } else 1
                loadPreview(uri, pdfFlag, 0)
            }
        }
    }

    val saveSignedDocLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument(if (isPdf) "application/pdf" else "image/png")
    ) { saveUri ->
        val srcUri = docUri
        val sigBmp = signatureBitmap
        if (saveUri != null && srcUri != null && sigBmp != null) {
            scope.launch {
                isProcessing = true
                try {
                    withContext(Dispatchers.IO) {
                        if (isPdf) {
                            VisualSignatureHelper.signAndSavePdf(
                                context, srcUri, saveUri, sigBmp,
                                currentPage, sigCenterX, sigCenterY, sigWidthNorm
                            )
                        } else {
                            VisualSignatureHelper.signAndSaveImage(
                                context, srcUri, saveUri, sigBmp,
                                sigCenterX, sigCenterY, sigWidthNorm
                            )
                        }
                    }
                    statusMsg = "Success! Signed ${if (isPdf) "PDF" else "Photo"} save ho gayi!"
                } catch (e: Exception) {
                    statusMsg = "Save error: ${e.localizedMessage}"
                } finally {
                    isProcessing = false
                }
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (signatureBitmap == null) {
            Card(
                colors = CardDefaults.cardColors(containerColor = Color(0xFFFFF4CE)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Text(
                        "Pehle 'Draw Sign' tab me jaakar apna signature draw karein.",
                        fontWeight = FontWeight.Medium,
                        color = Color(0xFF664D03)
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    Button(onClick = onNeedSignature) { Text("Go to Draw Sign") }
                }
            }
        }

        Button(
            onClick = { docPicker.launch(arrayOf("application/pdf", "image/*")) },
            modifier = Modifier.fillMaxWidth()
        ) { Text("Load PDF or Photo") }

        Text("Selected: $docName", fontSize = 13.sp, color = Color.Gray)

        if (isPdf && pageCount > 1) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedButton(
                    onClick = {
                        if (currentPage > 0) {
                            currentPage--
                            docUri?.let { loadPreview(it, true, currentPage) }
                        }
                    },
                    enabled = currentPage > 0
                ) { Text("<- Prev") }

                Text("Page ${currentPage + 1} of $pageCount", fontWeight = FontWeight.Bold)

                OutlinedButton(
                    onClick = {
                        if (currentPage < pageCount - 1) {
                            currentPage++
                            docUri?.let { loadPreview(it, true, currentPage) }
                        }
                    },
                    enabled = currentPage < pageCount - 1
                ) { Text("Next ->") }
            }
        }

        val pBmp = previewBitmap
        if (pBmp != null) {
            Text(
                "Tip: Sign ko ungli se drag karke sahi jagah rakhein:",
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium
            )

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .aspectRatio(pBmp.width.toFloat() / pBmp.height.toFloat())
                    .border(1.dp, Color.Gray)
                    .onSizeChanged { previewBoxSize = it }
            ) {
                Image(
                    bitmap = pBmp.asImageBitmap(),
                    contentDescription = "Document Preview",
                    contentScale = ContentScale.FillBounds,
                    modifier = Modifier.fillMaxSize()
                )

                if (signatureBitmap != null && previewBoxSize.width > 0) {
                    val sigW = previewBoxSize.width * sigWidthNorm
                    val sigH = sigW * (signatureBitmap.height.toFloat() / signatureBitmap.width.toFloat())
                    val offsetX = (sigCenterX * previewBoxSize.width - sigW / 2f).roundToInt()
                    val offsetY = (sigCenterY * previewBoxSize.height - sigH / 2f).roundToInt()

                    Image(
                        bitmap = signatureBitmap.asImageBitmap(),
                        contentDescription = "Draggable Signature",
                        modifier = Modifier
                            .offset { IntOffset(offsetX, offsetY) }
                            .width(with(density) { sigW.toDp() })
                            .height(with(density) { sigH.toDp() })
                            .border(1.dp, Color.Blue.copy(alpha = 0.5f))
                            .pointerInput(Unit) {
                                detectDragGestures { change, dragAmount ->
                                    change.consume()
                                    if (previewBoxSize.width > 0 && previewBoxSize.height > 0) {
                                        sigCenterX = (sigCenterX + dragAmount.x / previewBoxSize.width)
                                            .coerceIn(0.05f, 0.95f)
                                        sigCenterY = (sigCenterY + dragAmount.y / previewBoxSize.height)
                                            .coerceIn(0.05f, 0.95f)
                                    }
                                }
                            }
                    )
                }
            }

            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Sign Size:", fontSize = 14.sp)
                Slider(
                    value = sigWidthNorm,
                    onValueChange = { sigWidthNorm = it },
                    valueRange = 0.10f..0.60f,
                    modifier = Modifier.weight(1f)
                )
            }

            Button(
                onClick = {
                    if (signatureBitmap == null) {
                        Toast.makeText(context, "Pehle Draw Sign tab me sign banayein!", Toast.LENGTH_SHORT).show()
                        return@Button
                    }
                    BiometricHelper.authenticate(
                        activity = activity,
                        title = "Biometric Lock",
                        subtitle = "Signed file save karne ke liye Fingerprint/PIN verify karein",
                        onSuccess = {
                            val outName = if (isPdf) "signed_$docName"
                            else "signed_${docName.substringBeforeLast('.')}.png"
                            saveSignedDocLauncher.launch(outName)
                        },
                        onError = { msg -> statusMsg = msg }
                    )
                },
                enabled = !isProcessing && signatureBitmap != null,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Verify Biometric & Save Signed ${if (isPdf) "PDF" else "Photo"}")
            }
        }

        if (isProcessing) {
            CircularProgressIndicator(modifier = Modifier.align(Alignment.CenterHorizontally))
        }

        if (statusMsg.isNotEmpty()) {
            Text(
                text = statusMsg,
                color = if (statusMsg.startsWith("Success")) Color(0xFF107C10) else Color.Red,
                fontWeight = FontWeight.Medium
            )
        }
    }
}

@Composable
fun CryptoSignTab(activity: FragmentActivity) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var selectedFileUri by remember { mutableStateOf<Uri?>(null) }
    var selectedFileName by remember { mutableStateOf("Koi file select nahi hai") }
    var selectedSigUri by remember { mutableStateOf<Uri?>(null) }
    var selectedSigName by remember { mutableStateOf("Koi .sig file select nahi hai") }

    var pendingSigBytes by remember { mutableStateOf<ByteArray?>(null) }
    var statusMsg by remember { mutableStateOf("") }
    var isSuccess by remember { mutableStateOf<Boolean?>(null) }
    var isProcessing by remember { mutableStateOf(false) }

    val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            selectedFileUri = uri
            selectedFileName = getFileName(context, uri)
            statusMsg = ""
            isSuccess = null
        }
    }

    val saveSigLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { saveUri ->
        val bytes = pendingSigBytes
        if (saveUri != null && bytes != null) {
            scope.launch {
                try {
                    withContext(Dispatchers.IO) {
                        context.contentResolver.openOutputStream(saveUri)?.use { it.write(bytes) }
                    }
                    statusMsg = "Success! File ka Cryptographic Signature (.sig) save ho gaya."
                    isSuccess = true
                } catch (e: Exception) {
                    statusMsg = "Save error: ${e.localizedMessage}"
                    isSuccess = false
                } finally {
                    pendingSigBytes = null
                }
            }
        }
    }

    val sigPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            selectedSigUri = uri
            selectedSigName = getFileName(context, uri)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Text("Kisi bhi File par Real Digital Signature", fontWeight = FontWeight.Bold, fontSize = 17.sp)
        Text(
            "Ye ZIP, DOCX, Video, APK, PDF har file ko SHA256withRSA se sign aur verify karta hai.",
            fontSize = 13.sp,
            color = Color.Gray
        )

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(14.dp)) {
                Text("1. File: $selectedFileName", fontSize = 14.sp)
                Spacer(modifier = Modifier.height(8.dp))
                Button(
                    onClick = { filePicker.launch(arrayOf("*/*")) },
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Load Any File (*/*)") }
                Spacer(modifier = Modifier.height(8.dp))
                Button(
                    onClick = {
                        val uri = selectedFileUri ?: return@Button
                        BiometricHelper.authenticate(
                            activity = activity,
                            title = "Biometric Lock",
                            subtitle = "File ko Digital Sign karne ke liye Fingerprint/PIN lagayein",
                            onSuccess = {
                                scope.launch {
                                    isProcessing = true
                                    try {
                                        val sigBytes = withContext(Dispatchers.IO) {
                                            CryptoSignatureHelper.signFile(context, uri)
                                        }
                                        pendingSigBytes = sigBytes
                                        saveSigLauncher.launch("$selectedFileName.sig")
                                    } catch (e: Exception) {
                                        statusMsg = "Sign error: ${e.localizedMessage}"
                                        isSuccess = false
                                    } finally {
                                        isProcessing = false
                                    }
                                }
                            },
                            onError = { err ->
                                statusMsg = err
                                isSuccess = false
                            }
                        )
                    },
                    enabled = !isProcessing && selectedFileUri != null,
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Biometric Verify & Sign (.sig)") }
            }
        }

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(14.dp)) {
                Text("2. Verify File Integrity", fontWeight = FontWeight.Bold)
                Spacer(modifier = Modifier.height(6.dp))
                Text("Signature: $selectedSigName", fontSize = 13.sp)
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedButton(
                    onClick = { sigPicker.launch(arrayOf("*/*")) },
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Load .sig File") }
                Spacer(modifier = Modifier.height(8.dp))
                Button(
                    onClick = {
                        val fUri = selectedFileUri ?: return@Button
                        val sUri = selectedSigUri ?: return@Button
                        scope.launch {
                            isProcessing = true
                            try {
                                val valid = withContext(Dispatchers.IO) {
                                    CryptoSignatureHelper.verifyFile(context, fUri, sUri)
                                }
                                if (valid) {
                                    statusMsg = "VERIFIED: File bilkul original hai!"
                                    isSuccess = true
                                } else {
                                    statusMsg = "INVALID: File tamper hui hai ya galat .sig file hai!"
                                    isSuccess = false
                                }
                            } catch (e: Exception) {
                                statusMsg = "Verify error: ${e.localizedMessage}"
                                isSuccess = false
                            } finally {
                                isProcessing = false
                            }
                        }
                    },
                    enabled = !isProcessing && selectedFileUri != null && selectedSigUri != null,
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Verify File") }
            }
        }

        if (isProcessing) {
            CircularProgressIndicator(modifier = Modifier.align(Alignment.CenterHorizontally))
        }

        if (statusMsg.isNotEmpty()) {
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = if (isSuccess == true) Color(0xFFDFF6DD) else Color(0xFFFDE7E9)
                ),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = statusMsg,
                    color = if (isSuccess == true) Color(0xFF107C10) else Color(0xFFA80000),
                    fontWeight = FontWeight.Medium,
                    modifier = Modifier.padding(14.dp)
                )
            }
        }
    }
}

fun getFileName(context: Context, uri: Uri): String {
    var result = "unknown_file"
    context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
        if (cursor.moveToFirst()) {
            val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (index >= 0) result = cursor.getString(index)
        }
    }
    return result
}
