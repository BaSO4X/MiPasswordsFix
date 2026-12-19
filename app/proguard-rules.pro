# libxposed API 102 由框架在运行时提供，模块只做编译期引用
-dontwarn io.github.libxposed.**
-keep class com.yg.mipasswordsfix.** { *; }

# 入口类必须保留（META-INF/xposed/java_init.list 中声明的类名）
-keep class com.yg.mipasswordsfix.MainHook { *; }
