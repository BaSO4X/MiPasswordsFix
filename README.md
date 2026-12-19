# MIUI Passwords Fix (libxposed API 102)

OS4 密码管理（`com.miui.passwords`）无法保存密码的修复模块，基于 **libxposed 现代 API 102** 重写。

不使用已废弃的 `de.robv.android.xposed` 桥接层。

## 修复内容

### 一、本地 AES（对应原方案 `Lw2/f`）

```
key() = SHA-256("MIUI_PASSWORDS_SERVICE")   -> 32 字节
iv()  = "xiaomi.com\0\0\0\0\0\0"            -> 16 字节（10 字节字面量 + 6 个 0x00）
enc(plain, String[] tag) = Base64(AES/CBC/PKCS5Padding)
dec(cipherB64, ivFromDb) = AES 解密 -> UTF8
```

`tag[0]` 写入**真正的 16 字节 IV 的 base64**，而不是 `"SE"`。
原因：实测上层把 `tag[0]` 当作 IV 直接写进 `password_record.stringIv` 列，原先写入 `"SE"` 会产生 2 字节的非法 IV，导致库内条目无法解密、云端下发记录无法落地。

### 二、回退点

`Lw2/e;->b(String, String[])`（编码）的四个失败分支统一接管：

1. `g() == false`（SE 未就绪）
2. `seEncryptData` 返回 null
3. 异常分支
4. 超时分支（`Future.get(1s)` 超时）

`Lw2/e;->a(String, String)`（解码）的空结果 / 异常 / 超时分支回退到本地 AES 解密。
若第二个参数是合法 16 字节 base64，则作为 IV 使用；否则退回固定 `iv()`。

### 三、消除 `isXSpaceUserId` 崩溃

- `XSpaceUserHandle.isXSpaceUserId(int)` → `false`
- `XSpaceUserHandle.isXSpaceUserHandle(...)` → `false`
- `r2.f.g()` / `r2.c.g()` → `0` / `false`（兜底）

对应原方案把 `myUserId() + isXSpaceUserId()` 替换为 `0`。

## 工程结构（API 102）

```
app/src/main/
├── AndroidManifest.xml
├── res/values/strings.xml
├── resources/META-INF/xposed/
│   ├── module.prop        minApiVersion=102 / targetApiVersion=102 / staticScope=true
│   ├── scope.list         com.miui.passwords
│   └── java_init.list     com.yg.mipasswordsfix.MainHook
└── java/com/yg/mipasswordsfix/
    └── MainHook.java      extends XposedModule
```

依赖只有编译期引用，不打包进 APK：

```kotlin
compileOnly("io.github.libxposed:api:102.0.0")
```

## 构建

```sh
./gradlew :app:assembleDebug
```

Gradle 9.4.1 + AGP 9.2.1 + JDK 17 + compileSdk 37。
CI 会在上传前校验 APK 内的 `META-INF/xposed/` 三件套。

## 安装

1. 安装 APK
2. LSPosed 中启用模块，作用域勾选 **密码管理（`com.miui.passwords`）**
3. 强制停止密码管理后重新打开
4. 查看日志：

```sh
adb logcat -d | grep MiPasswordsFix
```

预期：

```
module loaded, process=com.miui.passwords
package ready: com.miui.passwords
hooked w2.e.b(String, String[])
hooked w2.e.a(String, String)
hooked XSpaceUserHandle.isXSpaceUserId -> false
hooked r2.f.g() xN
hooked r2.c.g() xN
```

保存密码后：

```
b() tagLen=.. tagBefore=..
b() fallback -> local AES, plainLen=.. tagAfter=<16 字节 IV 的 base64>
```

## 注意

密钥为固定派生值、IV 为固定值，本机自洽（能存能读）。
不同设备间请勿直接拷贝 `privacyData.db`，走云端同步不受影响。
