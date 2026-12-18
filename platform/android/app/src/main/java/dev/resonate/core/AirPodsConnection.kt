package dev.resonate.core

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothSocket
import android.util.Log
import java.io.IOException
import java.lang.reflect.Constructor
import kotlin.concurrent.thread

/**
 * Opens Apple's private AAP channel on an already-paired set of AirPods and
 * pumps frames between that socket and the native session.
 *
 * ## The Android problem, in one place
 *
 * AirPods negotiate L2CAP with Enhanced Retransmission Mode on PSM 0x1001.
 * Android's Bluetooth stack (Fluoride) rejects that FCR mode for sockets
 * opened by an app, so [BluetoothDevice.createL2capChannel] fails on most
 * devices. The bug has been open upstream since October 2024.
 *
 * Where it works without root:
 *   - Pixel on Android 16 QPR3 or later with a current Play system update
 *   - ColorOS / OxygenOS 16
 *
 * Everywhere else, including Samsung One UI on the Z Fold, the connect fails
 * and the only known workaround is an Xposed module that hooks
 * `l2c_fcr_chk_chan_modes` inside the Bluetooth process — which needs root,
 * and on Samsung hardware tripping Knox is permanent (no Wallet, no Secure
 * Folder).
 *
 * Battery level still works unrooted, because it is broadcast in the BLE
 * manufacturer advertisement rather than over this channel — see
 * [ProximityScanner]. ANC switching genuinely requires this socket.
 *
 * This class therefore reports *why* it failed instead of just throwing, so
 * the UI can say something truthful rather than "could not connect".
 */
class AirPodsConnection(
    private val device: BluetoothDevice,
    private val bridge: AapBridge,
) {
    sealed interface Result {
        data object Connected : Result
        /** The stack refused the FCR mode — the known Fluoride bug. */
        data object BlockedByBluetoothStack : Result
        data class Failed(val reason: String) : Result
    }

    @Volatile private var socket: BluetoothSocket? = null
    @Volatile private var running = false

    @SuppressLint("MissingPermission")
    fun connect(): Result {
        return try {
            val s = openSocket() ?: return Result.Failed("could not create socket")
            s.connect()
            socket = s
            running = true
            startReader(s)
            startWriter(s)
            bridge.start()
            Result.Connected
        } catch (e: IOException) {
            // The stack surfaces the FCR rejection as a generic IOException,
            // so match on the message rather than an error code.
            val msg = e.message.orEmpty()
            if (msg.contains("socket closed", ignoreCase = true) ||
                msg.contains("Connection refused", ignoreCase = true) ||
                msg.contains("EBADFD", ignoreCase = true)
            ) {
                Log.w(TAG, "L2CAP refused; likely the Fluoride FCR bug", e)
                Result.BlockedByBluetoothStack
            } else {
                Result.Failed(msg.ifEmpty { "connect failed" })
            }
        } catch (e: SecurityException) {
            Result.Failed("missing BLUETOOTH_CONNECT permission")
        }
    }

    @SuppressLint("MissingPermission")
    private fun openSocket(): BluetoothSocket? {
        // The public API exists from API 29 and is the right path when the
        // platform allows it.
        runCatching { return device.createInsecureL2capChannel(AAP_PSM) }
            .onFailure { Log.d(TAG, "createInsecureL2capChannel failed: $it") }

        // Older or vendor-modified stacks only expose the hidden constructor.
        // Signatures differ across releases, so try the known shapes in turn.
        return reflectiveSocket()
    }

    private fun reflectiveSocket(): BluetoothSocket? {
        val ctors: Array<Constructor<*>> = BluetoothSocket::class.java.declaredConstructors
        for (ctor in ctors) {
            val types = ctor.parameterTypes
            try {
                ctor.isAccessible = true
                val args: Array<Any?> = when (types.size) {
                    // (type, fd, auth, encrypt, device, port, uuid)
                    7 -> arrayOf(TYPE_L2CAP, -1, false, false, device, AAP_PSM, null)
                    // (type, fd, auth, encrypt, device, port, uuid, mitm, min16)
                    9 -> arrayOf(
                        TYPE_L2CAP, -1, false, false, device, AAP_PSM, null, false, false
                    )
                    else -> continue
                }
                return ctor.newInstance(*args) as BluetoothSocket
            } catch (e: Throwable) {
                Log.d(TAG, "constructor arity ${types.size} rejected: $e")
            }
        }
        return null
    }

    private fun startReader(s: BluetoothSocket) = thread(name = "aap-reader") {
        val buffer = ByteArray(1024)
        try {
            while (running) {
                // L2CAP preserves message boundaries, so one read is one frame.
                val n = s.inputStream.read(buffer)
                if (n <= 0) break
                bridge.onInbound(buffer, n)
            }
        } catch (e: IOException) {
            if (running) Log.w(TAG, "reader stopped", e)
        } finally {
            disconnect()
        }
    }

    private fun startWriter(s: BluetoothSocket) = thread(name = "aap-writer") {
        try {
            while (running) {
                val frames = bridge.drainOutbound()
                if (frames.isEmpty()) {
                    Thread.sleep(POLL_MS)
                    continue
                }
                for (frame in frames) {
                    s.outputStream.write(frame)
                    s.outputStream.flush()
                }
            }
        } catch (e: Exception) {
            if (running) Log.w(TAG, "writer stopped", e)
        }
    }

    fun disconnect() {
        running = false
        runCatching { socket?.close() }
        socket = null
    }

    companion object {
        private const val TAG = "AirPodsConnection"

        /** Apple's AAP control channel. */
        const val AAP_PSM = 0x1001

        /** BluetoothSocket.TYPE_L2CAP, which is @hide. */
        private const val TYPE_L2CAP = 3

        private const val POLL_MS = 20L

        /** AirPods report this as their Bluetooth vendor (Apple). */
        const val APPLE_VENDOR_ID = 0x004C

        @SuppressLint("MissingPermission")
        fun findPairedAirPods(adapter: BluetoothAdapter): List<BluetoothDevice> =
            runCatching {
                adapter.bondedDevices.filter { device ->
                    val name = device.name.orEmpty()
                    name.contains("AirPods", ignoreCase = true) ||
                        name.contains("Beats", ignoreCase = true)
                }
            }.getOrDefault(emptyList())
    }
}
