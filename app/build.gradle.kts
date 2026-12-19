plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "app.fluxshare.android"
    compileSdk = libs.versions.compileSdk.get().toInt()

    defaultConfig {
        applicationId = "app.fluxshare.android"
        minSdk = libs.versions.minSdk.get().toInt()
        targetSdk = libs.versions.targetSdk.get().toInt()
        versionCode = 1
        versionName = "0.1.0"
    }

    buildFeatures {
        compose = true
    }

    // CI builds sign with a keystore restored from the Actions cache so every APK
    // shares one key and installs over the previous one. The keystore and its
    // password live only in the runner's cache, never in the repository; a local
    // build has no such env var and keeps the default debug signing.
    val ciDebugKeystore = System.getenv("FLUXSHARE_DEBUG_KEYSTORE")
    if (ciDebugKeystore != null) {
        signingConfigs {
            create("ciDebug") {
                storeFile = file(ciDebugKeystore)
                storePassword = System.getenv("FLUXSHARE_DEBUG_STORE_PASSWORD")
                keyAlias = System.getenv("FLUXSHARE_DEBUG_KEY_ALIAS")
                keyPassword = System.getenv("FLUXSHARE_DEBUG_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        debug {
            if (ciDebugKeystore != null) {
                signingConfig = signingConfigs.getByName("ciDebug")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    // The BouncyCastle jars (bcpkix, bcutil, bcprov) each ship the same license
    // and notice files, so the APK merge would otherwise fail on duplicates.
    // TODO(M10): ship third party licenses (BouncyCastle, ZXing, CameraX)
    // through an in-app licenses screen or the README, since these bundled copies
    // are stripped.
    packaging {
        resources {
            excludes += setOf(
                "/META-INF/LICENSE.md",
                "/META-INF/NOTICE.md",
                "/META-INF/versions/9/OSGI-INF/MANIFEST.MF",
            )
        }
    }
}

dependencies {
    // The app module is the composition root. :transfer re-exports the platform
    // independent contracts it coordinates (transport, security, storage).
    implementation(project(":core"))
    implementation(project(":discovery"))
    implementation(project(":transfer"))
    // SAF storage for the dev-only Storage Lab screen (M4b).
    implementation(project(":storage-android"))
    // Android Keystore identity for the dev-only Transfer Lab (M5b).
    implementation(project(":security-android"))

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.foundation)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.activity.compose)

    // Phase 6a QR connection: ZXing encodes and decodes the QR code (pure Java,
    // Apache-2.0), CameraX supplies the preview and the YUV frames (Apache-2.0).
    // No Play Services and no ML Kit.
    implementation(libs.zxing.core)
    implementation(libs.androidx.camera.core)
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
}
