plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.example.ninebotkeydroid"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.example.ninebotkeydroid"
        minSdk = 26
        targetSdk = 34
        versionCode = 1
        versionName = "1.0"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

// 刻意零第三方依赖：协议栈只用 JDK 的 SHA-1/AES，UI 只用框架控件。
dependencies {}
