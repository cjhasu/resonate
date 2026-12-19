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
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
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

        setContent { MaterialTheme { Screen() } }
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

        Column(Modifier.fillMaxSize().padding(16.dp)) {
            Text("Receivers", style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(8.dp))

            if (receivers.isEmpty()) Text("Searching…")
            receivers.forEach { (name, address, port) ->
                ListItem(
                    headlineContent = { Text(name) },
                    supportingContent = { Text("$address:$port") },
                    modifier = Modifier.clickableRow { service?.connect(address, port) },
                )
            }

            // Discovery is a convenience, not a requirement: a receiver whose
            // mDNS replies never reach this phone (different Wi-Fi band, a
            // router that will not forward multicast across it) still accepts
            // a plain TCP connection on 7000. Typing the address skips mDNS
            // entirely.
            Spacer(Modifier.height(12.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(
                    value = manual,
                    onValueChange = { manual = it },
                    label = { Text("Address") },
                    placeholder = { Text("192.168.1.x") },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                Spacer(Modifier.width(8.dp))
                Button(
                    enabled = manual.isNotBlank(),
                    onClick = {
                        val host = manual.trim().substringBefore(':')
                        val p = manual.trim().substringAfter(':', "7000")
                            .toIntOrNull() ?: 7000
                        service?.connect(host, p)
                    },
                ) { Text("Connect") }
            }

            Spacer(Modifier.height(16.dp))
            Text("Status: ${state.name.lowercase()}${if (detail.isEmpty()) "" else " — $detail"}")

            if (state == SessionState.PAIRING_REQUIRED) {
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = pin,
                    onValueChange = { pin = it },
                    label = { Text("PIN shown on the speaker") },
                )
                Button(onClick = { service?.pairWithPin(pin) }) { Text("Pair") }
            }

            // End-to-end check: a tone needs no decoder and no file access,
            // so if this plays, the whole negotiation and audio path work.
            if (state == SessionState.READY || state == SessionState.STREAMING) {
                Spacer(Modifier.height(12.dp))
                Row {
                    Button(onClick = {
                        if (playing) {
                            service?.stopTone()
                            playing = false
                        } else {
                            playing = service?.startTone() == true
                        }
                    }) { Text(if (playing) "Stop tone" else "Play test tone") }
                    Spacer(Modifier.width(8.dp))
                    Button(onClick = { service?.setVolume(80) }) { Text("Vol 80%") }
                }
                Spacer(Modifier.height(8.dp))
                Button(onClick = {
                    if (capturing) {
                        service?.stopCapture()
                        capturing = false
                    } else {
                        startPhoneAudio()
                    }
                }) {
                    Text(if (capturing) "Stop phone audio" else "Stream phone audio")
                }
                Text(
                    "Plays whatever another app is playing. Turn the phone's " +
                        "own volume down -- capture copies the audio, it does " +
                        "not move it.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }

            Spacer(Modifier.height(24.dp))
            HorizontalDivider()
            Spacer(Modifier.height(16.dp))

            Text("AirPods", style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(8.dp))
            Text("Battery: $battery")
            Text("Noise control: ${noise?.name?.lowercase() ?: "unknown"}")

            if (ancBlocked) {
                Spacer(Modifier.height(8.dp))
                Card {
                    Column(Modifier.padding(12.dp)) {
                        Text(getString(R.string.anc_blocked_title))
                        Spacer(Modifier.height(4.dp))
                        Text(getString(R.string.anc_blocked_body))
                    }
                }
            }

            Spacer(Modifier.height(8.dp))
            Row {
                Button(onClick = { connectAirPods() }) { Text("Connect AirPods") }
                Spacer(Modifier.width(8.dp))
                Button(
                    enabled = !ancBlocked,
                    onClick = { noise = aap?.cycleNoiseControl() },
                ) { Text("Cycle ANC") }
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
