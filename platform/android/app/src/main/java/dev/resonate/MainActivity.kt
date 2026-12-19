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
import kotlinx.coroutines.delay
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

    private var receivers = mutableStateListOf<Found>()
    private var state by mutableStateOf(SessionState.IDLE)
    private var detail by mutableStateOf("")
    private var noise by mutableStateOf<NoiseControl?>(null)
    private var battery by mutableStateOf("—")
    private var ancBlocked by mutableStateOf(false)
    private var capturing by mutableStateOf(false)
    private var connectedTo by mutableStateOf("")
    private var volume by mutableStateOf(80f)
    private var pendingOffer by mutableStateOf<Found?>(null)
    private var offered = false
    private var pendingAutoCapture = false
    // What we are currently dialling, kept so a successful connection can be
    // remembered. The state callback knows nothing about which device it is.
    private var lastAttempt by mutableStateOf<Found?>(null)
    private var remembered by mutableStateOf<Found?>(null)
    private var connectedKind by mutableStateOf<DeviceKind?>(null)
    private var audioProfile by mutableStateOf(AudioProfile.FLAT)

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            val svc = (binder as PlaybackService.LocalBinder).service
            svc.onStateChanged = { s, d ->
                state = s
                detail = d
                // Save only once a connection has actually succeeded: an
                // address that fails is worse than none, because it would be
                // retried on every launch.
                if (s == SessionState.READY) {
                    lastAttempt?.let { device ->
                        LastReceiver.save(this@MainActivity, device)
                        remembered = device
                    }
                }
            }
            svc.onReceiver = { n, a, p, m ->
                // A device answers on both _airplay._tcp and _raop._tcp, so the
                // address is the join key; the later record usually knows more.
                val at = receivers.indexOfFirst { it.address == a }
                val found = Found(n, a, p, m)
                if (at < 0) {
                    receivers.add(found)
                    // Offer the first speaker we find, once, without stealing
                    // the screen again later.
                    if (!offered && state != SessionState.STREAMING) {
                        offered = true
                        pendingOffer = found
                    }
                } else if (m.isNotEmpty() && receivers[at].model.isEmpty()) {
                    receivers[at] = found
                }
            }
            service = svc
            svc.startDiscovery()
            if (pendingAutoCapture) {
                pendingAutoCapture = false
                startPhoneAudio()
                return
            }
            // Dial the usual speaker straight away rather than waiting for
            // discovery: we already know its address, and on a network where
            // multicast does not reach us that wait would never end.
            // Once per process. Even with configChanges set, the Activity can
            // still be recreated (the system may kill it, or a change we did
            // not declare arrives), and redialling a speaker we are already
            // connected to would drop the stream and start over.
            remembered?.takeIf { !autoConnected }?.let { device ->
                autoConnected = true
                offered = true          // no "connect?" sheet over the top
                connectedTo = device.name
                connectedKind = device.kind
                lastAttempt = device
                svc.connect(device.address, device.port)
            }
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
        handleRouteLaunch(intent)
        remembered = LastReceiver.load(this)

        permissions.launch(
            arrayOf(
                android.Manifest.permission.BLUETOOTH_CONNECT,
                android.Manifest.permission.BLUETOOTH_SCAN,
                android.Manifest.permission.POST_NOTIFICATIONS,
            )
        )

        setContent { ResonateTheme { Screen() } }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleRouteLaunch(intent)
    }

    /**
     * Launched by the route provider when the user picked our speaker in the
     * system output switcher. The provider has already asked the service to
     * connect; what it cannot do is show the screen-capture consent dialog,
     * which only an Activity may do.
     */
    private fun handleRouteLaunch(intent: Intent?) {
        if (intent?.getBooleanExtra(EXTRA_AUTO_CAPTURE, false) != true) return
        intent.getStringExtra(EXTRA_ADDRESS)?.let { address ->
            connectedTo = address
            connectedKind = DeviceKind.SPEAKER
            pendingOffer = null
        }
        pendingAutoCapture = true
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
        var tab by remember { mutableStateOf(0) }
        var stats by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
        var rates by remember { mutableStateOf(listOf<Float>()) }

        // Poll the native counters only while the diagnostics tab is open, and
        // derive a rate by differencing the cumulative count: the streamer
        // keeps totals, and a totals graph would climb forever and say nothing.
        LaunchedEffect(tab, service) {
            if (tab != 1) return@LaunchedEffect
            var previous = -1L
            while (true) {
                val snapshot = service?.stats() ?: emptyMap()
                stats = snapshot
                val total = snapshot["packets_sent"]?.toLongOrNull() ?: 0L
                if (previous >= 0) {
                    val perSecond = ((total - previous) * 2).toFloat()
                    rates = (rates + perSecond.coerceAtLeast(0f)).takeLast(48)
                }
                previous = total
                delay(500)
            }
        }

        Box(
            Modifier
                .fillMaxSize()
                .background(Brush.verticalGradient(listOf(Ink.Base, Color(0xFF101722))))
        ) {
            Column(Modifier.fillMaxSize()) {
                TabStrip(
                    selected = tab,
                    onSelect = { tab = it },
                    modifier = Modifier.padding(horizontal = 20.dp, vertical = 14.dp),
                )
                Box(Modifier.weight(1f)) {
                    when (tab) {
                        0 -> PlayerTab()
                        else -> Column(
                            Modifier
                                .fillMaxSize()
                                .verticalScroll(rememberScrollState())
                                .padding(horizontal = 20.dp)
                                .padding(bottom = 32.dp)
                        ) {
                            StatsScreen(stats = stats, history = rates)
                        }
                    }
                }
            }

            pendingOffer?.let { device ->
                ConnectSheet(
                    device = device,
                    onConnect = {
                        connectedTo = device.name
                        connectedKind = device.kind
                        lastAttempt = device
                        service?.connect(device.address, device.port)
                        pendingOffer = null
                    },
                    onDismiss = { pendingOffer = null },
                )
            }
        }
    }

    @Composable
    private fun PlayerTab() {
        var pin by remember { mutableStateOf("") }
        var playing by remember { mutableStateOf(false) }
        var manual by remember { mutableStateOf("") }

        val ready = state == SessionState.READY || state == SessionState.STREAMING

        Column(
            Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp)
                .padding(bottom = 32.dp),
            verticalArrangement = Arrangement.spacedBy(18.dp),
        ) {
                StatusHero(
                    state = state,
                    target = connectedTo,
                    detail = detail,
                    kind = connectedKind,
                )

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

                if (ready) {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            SectionLabel("Sound", Modifier.weight(1f))
                            Text(
                                audioProfile.label,
                                style = MaterialTheme.typography.labelMedium,
                                color = Ink.Amber,
                            )
                        }
                        ProfilePicker(current = audioProfile) { picked ->
                            audioProfile = picked
                            service?.setAudioProfile(picked)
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

                    receivers.forEach { device ->
                        ReceiverCard(
                            device = device,
                            selected = connectedTo == device.name,
                            onClick = {
                                connectedTo = device.name
                                connectedKind = device.kind
                                lastAttempt = device
                                service?.connect(device.address, device.port)
                            },
                        )
                    }
                }

                remembered?.let { saved ->
                    Panel {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Column(Modifier.weight(1f)) {
                                SectionLabel("Reconnects automatically")
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    saved.name,
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = Ink.Text,
                                )
                            }
                            TextButton(onClick = {
                                LastReceiver.clear(this@MainActivity)
                                remembered = null
                            }) { Text("Forget", color = Ink.Muted) }
                        }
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
                                connectedKind = DeviceKind.SPEAKER
                                lastAttempt = Found(host, host, p)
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

    companion object {
        /** Survives Activity recreation; reset only when the process dies. */
        private var autoConnected = false

        const val EXTRA_AUTO_CAPTURE = "dev.resonate.AUTO_CAPTURE"
        const val EXTRA_ADDRESS = "dev.resonate.ADDRESS"
        const val EXTRA_PORT = "dev.resonate.PORT"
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
