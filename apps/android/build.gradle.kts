plugins {
    id("com.android.application") version "8.9.1"
    id("org.jetbrains.kotlin.android") version "2.1.20"
}

android {
    namespace = "dev.pallattu.kaaval"
    compileSdk = 36

    defaultConfig {
        applicationId = "dev.pallattu.kaaval"
        minSdk = 29
        targetSdk = 36
        versionCode = 6
        versionName = "0.0.6"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    sourceSets {
        getByName("main") {
            manifest.srcFile("AndroidManifest.xml")
            java.srcDirs("src/main/kotlin")
            res.srcDirs("src/main/res")
        }
    }
}

// Zero third-party runtime dependencies (NK-962). Uses platform Android SDK and Kotlin stdlib only.
dependencies {
}
