package com.ingroupe.verifier

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.ingroupe.verifier.res.Res
import com.ingroupe.verifier.res.logo
import kotlinx.coroutines.launch
import org.jetbrains.compose.resources.decodeToImageBitmap
import org.jetbrains.compose.resources.painterResource
import org.multipaz.compose.camera.CameraCaptureResolution
import org.multipaz.compose.camera.CameraSelection
import org.multipaz.compose.permissions.rememberBluetoothPermissionState
import org.multipaz.compose.permissions.rememberCameraPermissionState
import org.multipaz.compose.qrcode.QrCodeScanner

// IN Groupe Person Portal palette (same tokens as the demo issuer portal's base.css)
val Primary = Color(0xFF003087)
val PrimaryHover = Color(0xFF002973)
val Accent = Color(0xFFE4002B)
val Ink = Color(0xFF14263A)
val Bg = Color(0xFFF3F6F8)
val Border = Color(0xFFD8E1E9)
val Muted = Color(0xFF556A80)
val Ok = Color(0xFF1B7F3B)

private val scheme = lightColorScheme(
    primary = Primary, onPrimary = Color.White, secondary = Accent, background = Bg,
    surface = Color.White, onSurface = Ink, onBackground = Ink, outline = Border,
)

sealed interface Screen {
    data object Home : Screen
    data class Pick(val kind: CredentialKind) : Screen
    data class Scan(val kind: CredentialKind, val scenario: Scenario) : Screen
    data class Reading(val kind: CredentialKind, val scenario: Scenario, val qr: String) : Screen
    data class Done(val kind: CredentialKind, val scenario: Scenario, val result: ReadResult) : Screen
    data class Failed(val kind: CredentialKind, val scenario: Scenario, val message: String) : Screen
}

@Composable
fun App() {
    var screen by remember { mutableStateOf<Screen>(Screen.Home) }
    MaterialTheme(colorScheme = scheme) {
        Column(Modifier.fillMaxSize().background(Bg)) {
            Header()
            Box(Modifier.weight(1f).fillMaxWidth()) {
                when (val s = screen) {
                    Screen.Home -> HomeScreen { screen = Screen.Pick(it) }
                    is Screen.Pick -> ScenarioScreen(s.kind, onBack = { screen = Screen.Home }) { screen = Screen.Scan(s.kind, it) }
                    is Screen.Scan -> ScanScreen(s, onBack = { screen = Screen.Pick(s.kind) }) { screen = Screen.Reading(s.kind, s.scenario, it) }
                    is Screen.Reading -> ReadingScreen(s) { screen = it }
                    is Screen.Done -> ResultScreen(s) { screen = Screen.Home }
                    is Screen.Failed -> FailedScreen(s, onRetry = { screen = Screen.Scan(s.kind, s.scenario) }) { screen = Screen.Home }
                }
            }
        }
    }
}

@Composable
private fun Header() {
    Column(Modifier.fillMaxWidth().background(Color.White)) {
        Row(
            Modifier.fillMaxWidth().statusBarsPadding().padding(horizontal = 16.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Image(painterResource(Res.drawable.logo), "IN Groupe", Modifier.height(36.dp), contentScale = ContentScale.Fit)
            Spacer(Modifier.weight(1f))
            Text("Proximity Verifier", color = Primary, fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
        }
        Box(Modifier.fillMaxWidth().height(3.dp).background(Accent))
    }
}

@Composable
private fun Page(content: @Composable ColumnScope.() -> Unit) {
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp).navigationBarsPadding(),
        verticalArrangement = Arrangement.spacedBy(12.dp),
        content = content,
    )
}

@Composable
private fun Title(t: String, sub: String? = null) {
    Text(t, color = Ink, fontSize = 22.sp, fontWeight = FontWeight.Bold)
    if (sub != null) Text(sub, color = Muted, fontSize = 14.sp)
}

@Composable
private fun CardRow(title: String, subtitle: String, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).background(Color.White)
            .border(BorderStroke(1.dp, Border), RoundedCornerShape(10.dp)).clickable(onClick = onClick).padding(16.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(title, color = Primary, fontWeight = FontWeight.SemiBold, fontSize = 16.sp)
            Spacer(Modifier.height(2.dp))
            Text(subtitle, color = Muted, fontSize = 13.sp)
        }
        Text("›", color = Accent, fontSize = 24.sp)
    }
}

@Composable
private fun PrimaryButton(text: String, onClick: () -> Unit, enabled: Boolean = true) {
    Button(
        onClick, enabled = enabled, modifier = Modifier.fillMaxWidth().height(48.dp), shape = RoundedCornerShape(8.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Primary, contentColor = Color.White),
    ) { Text(text, fontWeight = FontWeight.SemiBold) }
}

@Composable
private fun GhostButton(text: String, onClick: () -> Unit) {
    OutlinedButton(
        onClick, modifier = Modifier.fillMaxWidth().height(48.dp), shape = RoundedCornerShape(8.dp),
        border = BorderStroke(1.dp, Primary),
    ) { Text(text, color = Primary, fontWeight = FontWeight.SemiBold) }
}

@Composable
private fun HomeScreen(onPick: (CredentialKind) -> Unit) = Page {
    Title("Verify a credential in person", "Choose the type of credential to verify, then scan the QR code shown by the holder's wallet.")
    Catalog.all.forEach { CardRow(it.title, it.subtitle) { onPick(it) } }
    Text("Reads mdoc credentials over Bluetooth (ISO/IEC 18013-5). Nothing is stored; results live in memory only.",
        color = Muted, fontSize = 12.sp)
}

@Composable
private fun ScenarioScreen(kind: CredentialKind, onBack: () -> Unit, onPick: (Scenario) -> Unit) = Page {
    Title(kind.title, "Choose the in-person scenario. It decides which attributes are requested.")
    kind.scenarios.forEach { CardRow(it.title, it.description) { onPick(it) } }
    GhostButton("Back", onBack)
}

@Composable
private fun ScanScreen(s: Screen.Scan, onBack: () -> Unit, onCode: (String) -> Unit) {
    val camera = rememberCameraPermissionState()
    val bluetooth = rememberBluetoothPermissionState()
    val scope = rememberCoroutineScope()
    Page {
        Title("Scan the wallet's QR code", "${s.kind.title} · ${s.scenario.title}")
        if (!bluetooth.isGranted) {
            Text("Bluetooth permission is needed to talk to the wallet.", color = Ink)
            PrimaryButton("Allow Bluetooth", { scope.launch { bluetooth.launchPermissionRequest() } })
        } else if (!camera.isGranted) {
            Text("Camera permission is needed to scan the QR code.", color = Ink)
            PrimaryButton("Allow camera", { scope.launch { camera.launchPermissionRequest() } })
        } else {
            var fired by remember { mutableStateOf(false) }
            Box(
                Modifier.fillMaxWidth().aspectRatio(1f).clip(RoundedCornerShape(12.dp)).border(BorderStroke(2.dp, Primary), RoundedCornerShape(12.dp)),
            ) {
                QrCodeScanner(
                    modifier = Modifier.fillMaxSize(),
                    cameraSelection = CameraSelection.DEFAULT_BACK_CAMERA,
                    captureResolution = CameraCaptureResolution.MEDIUM,
                    showCameraPreview = true,
                ) { code ->
                    if (code != null && code.startsWith("mdoc:") && !fired) { fired = true; onCode(code) }
                }
            }
            Text("In the wallet, choose “Share in person / show QR code” and point this camera at it.", color = Muted, fontSize = 13.sp)
        }
        GhostButton("Back", onBack)
    }
}

@Composable
private fun ReadingScreen(s: Screen.Reading, go: (Screen) -> Unit) {
    var status by remember { mutableStateOf("Starting…") }
    LaunchedEffect(s.qr) {
        try {
            val r = ProximityReader.read(s.qr, s.kind, s.scenario) { status = it }
            go(Screen.Done(s.kind, s.scenario, r))
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Throwable) {
            go(Screen.Failed(s.kind, s.scenario, e.message ?: e.toString()))
        }
    }
    Column(Modifier.fillMaxSize().padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
        CircularProgressIndicator(color = Primary)
        Spacer(Modifier.height(16.dp))
        Text(status, color = Ink, fontWeight = FontWeight.SemiBold)
        Text("Keep the phones close together.", color = Muted, fontSize = 13.sp)
    }
}

@Composable
private fun ResultScreen(s: Screen.Done, onDone: () -> Unit) = Page {
    Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).background(Ok).padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
        Column {
            Text("✓ Credential verified", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 18.sp)
            Text("${s.kind.title} · ${s.scenario.title}", color = Color.White, fontSize = 13.sp)
        }
    }
    Column(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).background(Color.White).border(BorderStroke(1.dp, Border), RoundedCornerShape(10.dp)).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        s.result.claims.forEach { c ->
            Column {
                Text(c.label, color = Muted, fontSize = 12.sp)
                if (c.image != null) {
                    val bmp: ImageBitmap? = remember(c.image) { runCatching { c.image.decodeToImageBitmap() }.getOrNull() }
                    if (bmp != null) Image(bmp, c.label, Modifier.height(140.dp).clip(RoundedCornerShape(8.dp)))
                    else Text("(image could not be displayed)", color = Ink)
                } else Text(c.text ?: "", color = Ink, fontWeight = FontWeight.SemiBold, fontSize = 16.sp)
            }
        }
    }
    Text("Issuer: ${s.result.issuerName}\nDocument valid until ${s.result.validUntil}", color = Muted, fontSize = 12.sp)
    s.result.notes.forEach { Text("• $it", color = Muted, fontSize = 12.sp) }
    PrimaryButton("Verify another credential", onDone)
}

@Composable
private fun FailedScreen(s: Screen.Failed, onRetry: () -> Unit, onHome: () -> Unit) = Page {
    Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).background(Accent).padding(14.dp)) {
        Text("Verification failed", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 18.sp)
    }
    Text(s.message, color = Ink, fontSize = 11.sp, lineHeight = 14.sp, fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace)
    PrimaryButton("Scan again", onRetry)
    GhostButton("Back to start", onHome)
}
