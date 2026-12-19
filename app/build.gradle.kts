plugins {
    id("com.android.application")
}

android {
    // API 102 模块使用纯 Java 入口（libxposed XposedModule）
    enableKotlin = false
    namespace = "com.yg.mipasswordsfix"
    compileSdk = 37

    defaultConfig {
        applicationId = "com.yg.mipasswordsfix"
        minSdk = 34
        targetSdk = 37
        versionCode = 2
        versionName = "2.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    // libxposed 现代 API 102（编译期仅，不打包进 APK）
    compileOnly("io.github.libxposed:api:102.0.0")
}
