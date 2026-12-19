package dev.resonate

/** One discovered receiver, as the UI needs it. */
data class Found(
    val name: String,
    val address: String,
    val port: Int,
    val model: String = "",
) {
    val kind: DeviceKind get() = deviceKindOf(model, port, false)

    /** "HomePod mini · AirPlay 2" -- what the device is, in plain words. */
    val subtitle: String
        get() = when {
            model.startsWith("AudioAccessory5") -> "HomePod mini"
            model.startsWith("AudioAccessory") -> "HomePod"
            model.startsWith("AppleTV") -> "Apple TV"
            model.startsWith("Mac") -> "Mac"
            port == 8009 -> "Chromecast"
            model.isNotEmpty() -> model
            else -> "AirPlay speaker"
        }
}
