rootProject.name = "MiPasswordsFix"

pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        // XposedBridge API 82，LSPosed 102 向后兼容
        maven("https://api.xposed.info/")
    }
}

include(":app")
