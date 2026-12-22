plugins {
    id("com.android.application")
}

android {
    namespace = "org.nobootloader.deeppipe"
    compileSdk = 35

    defaultConfig {
        applicationId = "org.nobootloader.deeppipe"
        minSdk = 26
        targetSdk = 35
        versionCode = 3
        versionName = "1.0.2"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        // librunas.so is a static ELF *executable* shipped as a jniLib so that
        // Android extracts it into nativeLibraryDir, where the app may exec it.
        jniLibs {
            useLegacyPackaging = true
        }
    }
}
