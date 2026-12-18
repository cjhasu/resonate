# JNI looks these up by name at runtime, so R8 must not rename or strip them.
-keepclasseswithmembernames class * {
    native <methods>;
}
-keep class dev.resonate.core.AapBridge { *; }
-keep class dev.resonate.core.AirPlayBridge { *; }
# Callback interfaces are invoked from native code by signature.
-keep interface dev.resonate.core.AapListener { *; }
-keep interface dev.resonate.core.AirPlayListener { *; }
