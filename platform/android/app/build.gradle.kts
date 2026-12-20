import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// Release signing, kept out of the repository.
//
// Gradle reads keystore.properties if it exists; without it the release build
// still configures, it just produces an unsigned APK. That way a clone builds
// for anyone, while releases are signed by whoever holds the key.
val keystorePropertiesFile = rootProject.file("keystore.properties")
val keystoreProperties = Properties().apply {
    if (keystorePropertiesFile.exists()) {
        keystorePropertiesFile.inputStream().use { load(it) }
    }
}

android {
    namespace = "dev.resonate"
    compileSdk = 35
    // Pinned so a future SDK update cannot silently switch toolchains under
    // the prebuilt OpenSSL, which is compiled against this exact NDK.
    ndkVersion = "27.1.12297006"

    defaultConfig {
        applicationId = "dev.resonate"
        // createInsecureL2capChannel needs API 29; the proximity and route
        // provider pieces need 30+.
        minSdk = 30
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"

        ndk {
            // 64-bit only: every device that can run this has an arm64 ABI,
            // and dropping armeabi-v7a halves build time.
            // The Z Fold 8 is arm64. x86_64 only matters for the emulator,
            // and each ABI costs its own OpenSSL cross-compile, so leave it
            // out until an emulator build is actually wanted.
            abiFilters += listOf("arm64-v8a")
        }

        externalNativeBuild {
            cmake {
                arguments += listOf(
                    "-DANDROID_STL=c++_shared",
                    "-DCMAKE_BUILD_TYPE=Release",
                )
                cppFlags += "-std=c++17"
            }
        }
    }

    // Native libraries must be stored uncompressed and page-aligned in the
    // APK for a 16 KB device to map them directly.
    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
    }

    externalNativeBuild {
        cmake {
            path = file("../CMakeLists.txt")
            version = "3.22.1"
        }
    }

    signingConfigs {
        create("release") {
            if (keystoreProperties.getProperty("storeFile") != null) {
                storeFile = file(keystoreProperties.getProperty("storeFile"))
                storePassword = keystoreProperties.getProperty("storePassword")
                keyAlias = keystoreProperties.getProperty("keyAlias")
                keyPassword = keystoreProperties.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            if (keystoreProperties.getProperty("storeFile") != null) {
                signingConfig = signingConfigs.getByName("release")
            }
            isMinifyEnabled = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions { jvmTarget = "17" }

    buildFeatures { compose = true }
    composeOptions { kotlinCompilerExtensionVersion = "1.5.14" }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.activity:activity-compose:1.9.2")
    implementation("androidx.compose.material3:material3:1.3.0")
    implementation("androidx.lifecycle:lifecycle-service:2.8.6")
    implementation("androidx.media:media:1.7.0")
    // Pairings hold long-term secret keys; they do not belong in plain prefs.
    implementation("androidx.security:security-crypto:1.1.0-alpha06")
}
