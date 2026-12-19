package dev.resonate

/**
 * What the route provider knows about, shared with the playback service.
 *
 * Both run in the same process, so a plain object is enough — but they have
 * independent lifecycles: the system can start the provider when our app is
 * not open, and can stop it while playback continues. Neither may hold a
 * reference to the other, hence this in the middle.
 */
object RouteRegistry {

    private val devices = linkedMapOf<String, Found>()
    private val listeners = mutableSetOf<() -> Unit>()

    /** Keyed by address: a device answers on two service types with one IP. */
    @Synchronized
    fun put(device: Found) {
        val existing = devices[device.address]
        // Keep whichever record knows more; the _raop reply often lacks the
        // model that the _airplay one carries.
        if (existing != null && device.model.isEmpty() && existing.model.isNotEmpty()) return
        devices[device.address] = device
        snapshotListeners().forEach { it() }
    }

    @Synchronized
    fun all(): List<Found> = devices.values.toList()

    @Synchronized
    fun find(routeId: String): Found? = devices[routeId]

    @Synchronized
    fun addListener(l: () -> Unit) {
        listeners.add(l)
    }

    @Synchronized
    fun removeListener(l: () -> Unit) {
        listeners.remove(l)
    }

    @Synchronized
    private fun snapshotListeners(): List<() -> Unit> = listeners.toList()
}
