plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.yg.mipasswordsfix"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.yg.mipasswordsfix"
        minSdk = 30
        targetSdk = 34
        versionCode = 1
        versionName = "1.0"
    }

    // LSPosed 模块声明：没有 xposedmodule 等元数据就不会被识别
    androidComponents {
        onVariants(selector().all()) { variant ->
            variant.manifestPlaceholders.put("XPOSED_MODULE", "true")
        }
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
    kotlinOptions {
        jvmTarget = "17"
    }

    packaging {
        resources.excludes += setOf(
            "META-INF/**",
            "kotlin/**"
        )
    }
}

dependencies {
    // Xposed API 82（LSPosed 102 兼容本 API）
    compileOnly("de.robv.android.xposed:api:82")
    compileOnly("de.robv.android.xposed:api:82:sources")
}
