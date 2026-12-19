package dev.resonate

import android.content.Context

/**
 * The speaker you used last, so the app can reconnect without being asked.
 *
 * Plain SharedPreferences rather than the encrypted store that holds pairing
 * secrets: an address and a name are not secrets, and putting them behind a
 * keystore-backed file would mean a slow read on the path that is supposed to
 * save time.
 */
object LastReceiver {

    private const val FILE = "last_receiver"
    private const val KEY_NAME = "name"
    private const val KEY_ADDRESS = "address"
    private const val KEY_PORT = "port"
    private const val KEY_MODEL = "model"

    fun save(context: Context, device: Found) {
        context.prefs().edit()
            .putString(KEY_NAME, device.name)
            .putString(KEY_ADDRESS, device.address)
            .putInt(KEY_PORT, device.port)
            .putString(KEY_MODEL, device.model)
            .apply()
    }

    fun load(context: Context): Found? {
        val p = context.prefs()
        val address = p.getString(KEY_ADDRESS, null) ?: return null
        return Found(
            name = p.getString(KEY_NAME, address) ?: address,
            address = address,
            port = p.getInt(KEY_PORT, 7000),
            model = p.getString(KEY_MODEL, "") ?: "",
        )
    }

    fun clear(context: Context) {
        context.prefs().edit().clear().apply()
    }

    private fun Context.prefs() =
        getSharedPreferences(FILE, Context.MODE_PRIVATE)
}
