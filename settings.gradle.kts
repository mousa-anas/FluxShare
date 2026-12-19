pluginManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        // Google Maven only serves AndroidX and Google's Android artifacts. The
        // content filter says so explicitly, which keeps JVM-only libraries such
        // as com.google.zxing:core (Phase 6a QR codes) from being requested from
        // Google Maven first and found on Maven Central instead. Same style as
        // the pluginManagement block above.
        google {
            content {
                includeGroupByRegex("androidx\\..*")
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google\\.android.*")
            }
        }
        mavenCentral()
    }
}

rootProject.name = "FluxShare"

include(":app")
include(":core")
include(":protocol")
include(":transport")
include(":discovery")
include(":security")
include(":security-android")
include(":storage")
include(":storage-android")
include(":transfer")
