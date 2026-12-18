package dev.resonate.core

/** Platform-side persistence for AirPlay pairings, keyed by receiver id. */
interface PairingStorage {
    fun load(deviceId: String): ByteArray?
    fun save(deviceId: String, blob: ByteArray)
    fun erase(deviceId: String)
}
