package dev.resonate

import android.bluetooth.BluetoothManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Bundle
import android.os.IBinder
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import android.Manifest
import android.content.pm.PackageManager
import android.media.projection.MediaProjectionManager
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.resonate.core.AapBridge
import dev.resonate.core.AapListener
import dev.resonate.core.AirPodsConnection
import dev.resonate.core.NoiseControl
import dev.resonate.core.SessionState

/**
 * Deliberately plain: this is a harness for the two subsystems, not a
 * finished player. It shows discovered receivers, the pairing prompt, and
 * AirPods state including the honest failure message when the Bluetooth
 * stack blocks the control channel.
 */
class MainActivity : ComponentActivity(), AapListener {

    private var service by mutableStateOf<PlaybackService?>(null)
    private var aap: AapBridge? = null
    private var airpods: AirPodsConnection? = null

    private var receivers = mutableStateListOf<Triple<String, String, Int>>()
    private var state by mutableStateOf(SessionState.IDLE)
    private var detail by mutableStateOf("")
    private var noise by mutableStateOf<NoiseControl?>(null)
    private var battery by mutableStateOf("—")
    private var ancBlocked by mutableStateOf(false)
    private var capturing by mutableStateOf(false)
    private var connectedTo by mutableStateOf("")
    private var volume by mutableStateOf(80f)

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            val svc = (binder as PlaybackService.LocalBinder).service
            svc.onStateChanged = { s, d -> state = s; detail = d }
            svc.onReceiver = { n, a, p ->
                if (receivers.none { it.second == a }) receivers.add(Triple(n, a, p))
            }
            service = svc
            svc.startDiscovery()
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            service = null
        }
    }

    private val permissions = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { bindService(Intent(this, PlaybackService::class.java), connection, Context.BIND_AUTO_CREATE) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        permissions.launch(
            arrayOf(
                android.Manifest.permission.BLUETOOTH_CONNECT,
                android.Manifest.permission.BLUETOOTH_SCAN,
                android.Manifest.permission.POST_NOTIFICATIONS,
            )
        )

        setContent { ResonateTheme { Screen() } }
    }

    // The projection consent dialog. Its result is only valid for one
    // session, so it is requested each time capture starts.
    private val projectionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val data = result.data
        if (result.resultCode == RESULT_OK && data != null) {
            capturing = service?.startCapture(result.resultCode, data) == true
        } else {
            capturing = false
        }
    }

    private val audioPermission = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) requestProjection()
    }

    private fun requestProjection() {
        val mgr = getSystemService(MediaProjectionManager::class.java)
        projectionLauncher.launch(mgr.createScreenCaptureIntent())
    }

    private fun startPhoneAudio() {
        if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) !=
            PackageManager.PERMISSION_GRANTED) {
            audioPermission.launch(Manifest.permission.RECORD_AUDIO)
        } else {
            requestProjection()
        }
    }

    @Composable
    private fun Screen() {
        var pin by remember { mutableStateOf("") }
        var playing by remember { mutableStateOf(false) }
        var manual by remember { mutableStateOf("") }

        val ready = state == SessionState.READY || state == SessionState.STREAMING

        Box(
            Modifier
                .fillMaxSize()
                .background(Brush.verticalGradient(listOf(Ink.Base, Color(0xFF101722))))
        ) {
            Column(
                Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 20.dp)
                    .padding(top = 28.dp, bottom = 32.dp),
                verticalArrangement = Arrangement.spacedBy(18.dp),
            ) {
                Column {
                    Text(
                        "Resonate",
                        style = MaterialTheme.typography.headlineMedium,
                        fontWeight = FontWeight.Bold,
                        color = Ink.Text,
                        letterSpacing = (-0.5).sp,
                    )
                    Text(
                        "Phone audio, on the good speakers",
                        style = MaterialTheme.typography.bodyMedium,
                        color = Ink.Muted,
                    )
                }

                StatusHero(state = state, target = connectedTo, detail = detail)

                if (ready) {
                    Panel {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            SectionLabel("Volume", Modifier.weight(1f))
                            Text(
                                "${volume.toInt()}%",
                                style = MaterialTheme.typography.labelLarge,
                                color = Ink.Amber,
                            )
                        }
                        Slider(
                            value = volume,
                            onValueChange = { volume = it },
                            onValueChangeFinished = { service?.setVolume(volume.toInt()) },
                            valueRange = 0f..100f,
                        )

                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            Button(
                                modifier = Modifier.weight(1f),
                                onClick = {
                                    if (playing) {
                                        service?.stopTone()
                                        playing = false
                                    } else {
                                        playing = service?.startTone() == true
                                    }
                                },
                            ) { Text(if (playing) "Stop tone" else "Test tone") }

                            FilledTonalButton(
                                modifier = Modifier.weight(1f),
                                onClick = {
                                    if (capturing) {
                                        service?.stopCapture()
                                        capturing = false
                                    } else {
                                        startPhoneAudio()
                                    }
                                },
                            ) { Text(if (capturing) "Stop audio" else "Phone audio") }
                        }

                        if (capturing) {
                            Text(
                                "Capture copies the audio rather than moving it, " +
                                    "so turn the phone's own volume down.",
                                style = MaterialTheme.typography.bodySmall,
                                color = Ink.Muted,
                            )
                        }
                    }
                }

                if (state == SessionState.PAIRING_REQUIRED) {
                    Panel {
                        SectionLabel("Pairing")
                        Text(
                            "Enter the code shown on the speaker.",
                            style = MaterialTheme.typography.bodySmall,
                            color = Ink.Muted,
                        )
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            OutlinedTextField(
                                value = pin,
                                onValueChange = { pin = it },
                                singleLine = true,
                                label = { Text("PIN") },
                                modifier = Modifier.weight(1f),
                            )
                            Button(onClick = { service?.pairWithPin(pin) }) { Text("Pair") }
                        }
                    }
                }

                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        SectionLabel("Speakers", Modifier.weight(1f))
                        if (state == SessionState.DISCOVERING) {
                            Text(
                                "scanning",
                                style = MaterialTheme.typography.labelSmall,
                                color = Ink.Mint,
                            )
                        }
                    }

                    if (receivers.isEmpty()) {
                        Panel {
                            Text(
                                "Nothing found yet. Some speakers never answer a " +
                                    "scan across Wi-Fi bands -- type the address below.",
                                style = MaterialTheme.typography.bodySmall,
                                color = Ink.Muted,
                            )
                        }
                    }

                    receivers.forEach { (name, address, port) ->
                        ReceiverCard(
                            name = name,
                            address = address,
                            port = port,
                            selected = connectedTo == name,
                            onClick = {
                                connectedTo = name
                                service?.connect(address, port)
                            },
                        )
                    }
                }

                Panel {
                    SectionLabel("Connect by address")
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        OutlinedTextField(
                            value = manual,
                            onValueChange = { manual = it },
                            label = { Text("IP address") },
                            placeholder = { Text("192.168.1.68") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                        Button(
                            enabled = manual.isNotBlank(),
                            onClick = {
                                val host = manual.trim().substringBefore(':')
                                val p = manual.trim().substringAfter(':', "7000")
                                    .toIntOrNull() ?: 7000
                                connectedTo = host
                                service?.connect(host, p)
                            },
                        ) { Text("Go") }
                    }
                }

                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    SectionLabel("AirPods")
                    Panel {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Pill(battery, Ink.Mint)
                            Pill(noise?.name?.lowercase() ?: "unknown", Ink.Muted)
                        }

                        if (ancBlocked) {
                            Text(
                                getString(R.string.anc_blocked_title),
                                style = MaterialTheme.typography.titleSmall,
                                color = Ink.Danger,
                            )
                            Text(
                                getString(R.string.anc_blocked_body),
                                style = MaterialTheme.typography.bodySmall,
                                color = Ink.Muted,
                            )
                        }

                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            FilledTonalButton(
                                modifier = Modifier.weight(1f),
                                onClick = { connectAirPods() },
                            ) { Text("Connect") }
                            OutlinedButton(
                                modifier = Modifier.weight(1f),
                                enabled = !ancBlocked,
                                onClick = { noise = aap?.cycleNoiseControl() },
                            ) { Text("Cycle ANC") }
                        }
                    }
                }
            }
        }
    }

    private fun connectAirPods() {
        val manager = getSystemService(BluetoothManager::class.java)
        val adapter = manager?.adapter ?: return
        val device = AirPodsConnection.findPairedAirPods(adapter).firstOrNull() ?: return

        val bridge = AapBridge(this).also { aap = it }
        val conn = AirPodsConnection(device, bridge).also { airpods = it }

        Thread {
            when (val result = conn.connect()) {
                is AirPodsConnection.Result.Connected -> ancBlocked = false
                is AirPodsConnection.Result.BlockedByBluetoothStack -> ancBlocked = true
                is AirPodsConnection.Result.Failed -> detail = result.reason
            }
        }.start()
    }

    override fun onDeviceState(
        noiseControl: Int,
        leftPercent: Int,
        rightPercent: Int,
        casePercent: Int,
        inEar: Boolean,
    ) {
        runOnUiThread {
            noise = NoiseControl.fromWire(noiseControl)
            battery = buildString {
                fun part(label: String, v: Int) {
                    if (v >= 0) {
                        if (isNotEmpty()) append("  ")
                        append("$label $v%")
                    }
                }
                part("L", leftPercent)
                part("R", rightPercent)
                part("case", casePercent)
                if (isEmpty()) append("—")
            }
        }
    }

    override fun onDestroy() {
        airpods?.disconnect()
        aap?.close()
        runCatching { unbindService(connection) }
        super.onDestroy()
    }
}

// clickable is a Modifier extension, not a free function: it has to be
// chained, not constructed.
private fun Modifier.clickableRow(onClick: () -> Unit): Modifier =
    this.fillMaxWidth().clickable(onClick = onClick)
