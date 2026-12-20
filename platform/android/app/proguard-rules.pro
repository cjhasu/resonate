# JNI looks these up by name at runtime, so R8 must not rename or strip them.
-keepclasseswithmembernames class * {
    native <methods>;
}
-keep class dev.resonate.core.AapBridge { *; }
-keep class dev.resonate.core.AirPlayBridge { *; }
# Callback interfaces are invoked from native code by signature.
-keep interface dev.resonate.core.AapListener { *; }
-keep interface dev.resonate.core.AirPlayListener { *; }
# And the classes implementing them: native code resolves the callback on the
# concrete class via GetObjectClass + GetMethodID, so a renamed override would
# fail to resolve at runtime -- in release builds only, which is the worst
# place to discover it.
-keep class * implements dev.resonate.core.AapListener { *; }
-keep class * implements dev.resonate.core.AirPlayListener { *; }

# androidx.security's Tink dependency references annotations that exist only
# at compile time (error-prone, JSR-305). They are never loaded at runtime, so
# R8 only needs to be told not to treat their absence as an error.
-dontwarn com.google.errorprone.annotations.**
-dontwarn javax.annotation.**
-dontwarn javax.annotation.concurrent.**
