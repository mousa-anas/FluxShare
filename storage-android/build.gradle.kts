plugins {
    // Android library, matching the way :app declares its Android plugins.
    alias(libs.plugins.android.library)
}

android {
    namespace = "app.fluxshare.storage.android"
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
    // The provider implements the platform independent storage contracts, so
    // they are re-exported to whatever module hosts the app.
    api(project(":storage"))
    api(libs.kotlinx.coroutines.core)
}
