package dev.resonate

import android.content.Context
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import dev.resonate.core.PairingStorage
import java.util.UUID

/**
 * Stable identifier for this install, plus the backing store for pairings.
 *
 * Pairings contain a long-term Ed25519 secret. Losing it only means
 * re-entering a PIN, but leaking it would let another app on the device
 * impersonate this one to the speaker, so it lives in EncryptedSharedPreferences
 * rather than plain prefs.
 */
object DeviceIdentity {
    private const val PREFS = "resonate.identity"
    private const val KEY_DEVICE_ID = "device_id"

    fun get(context: Context): String {
        val prefs = prefs(context)
        prefs.getString(KEY_DEVICE_ID, null)?.let { return it }
        val id = "resonate-" + UUID.randomUUID().toString().take(8)
        prefs.edit().putString(KEY_DEVICE_ID, id).apply()
        return id
    }

    fun storage(context: Context): PairingStorage = object : PairingStorage {
        private val p = prefs(context)

        override fun load(deviceId: String): ByteArray? =
            p.getString(key(deviceId), null)
                ?.let { android.util.Base64.decode(it, android.util.Base64.NO_WRAP) }

        override fun save(deviceId: String, blob: ByteArray) {
            p.edit()
                .putString(
                    key(deviceId),
                    android.util.Base64.encodeToString(blob, android.util.Base64.NO_WRAP),
                )
                .apply()
        }

        override fun erase(deviceId: String) {
            p.edit().remove(key(deviceId)).apply()
        }

        private fun key(deviceId: String) = "pairing:$deviceId"
    }

    private fun prefs(context: Context) = EncryptedSharedPreferences.create(
        context,
        PREFS,
        MasterKey.Builder(context).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
    )
}
