plugins {
    // Android library, matching the way :storage-android declares its plugins.
    alias(libs.plugins.android.library)
}

android {
    namespace = "app.fluxshare.security.android"
    compileSdk = libs.versions.compileSdk.get().toInt()

    defaultConfig {
        minSdk = libs.versions.minSdk.get().toInt()
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    // The store implements the platform independent identity contract and wraps
    // the shared certificate code, so both are re-exported to the app module.
    api(project(":security"))
    api(libs.kotlinx.coroutines.core)
}
