# HyperOS Passwords Fix (libxposed API 102)

HyperOS 密码管理（`com.miui.passwords`）无法保存密码的修复模块，基于 **libxposed 现代 API 102**。

不使用已废弃的 `de.robv.android.xposed` 桥接层。

## 动态适配（不硬编码混淆名）

模块不在代码里写死混淆后的类名，而是在运行时用 **dex 字符串锚点扫描**定位目标：

| 目标 | 锚点（dex 内常量，混淆不改） |
| --- | --- |
| encode 方法所在类 | `base6AesEncode: SEProtector not ready`<br>`base6AesEncode: seEncryptData returned null` |
| decode 方法所在类 | `base6AesDecode timeout` |

定位到类后，再按**方法签名**挑出两个方法，完全不看方法名：

```
encode: (Ljava/lang/String;[Ljava/lang/String;)Ljava/lang/String;
decode: (Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;
```

扫描用零依赖的 `DexScanner`（直接解析 APK 内 `classes*.dex`），结果按 APK 指纹（路径+大小+修改时间）缓存到 `/data/local/tmp/mipasswordsfix_targets.properties`，指纹变化自动重扫。

已适配：

| 版本 | 混淆类名 | 是否验证 |
| --- | --- | --- |
| 1.1.28 | `w2.e` | 已验证 |
| 1.1.45 | `x2.e` | 已验证 |

锚点扫描失败时，退回已知历史类名 `x2.e` / `w2.e` 兜底。

## 修复内容

### 一、本地 AES（对应原方案 `Lw2/f`）

```
key() = SHA-256("MIUI_PASSWORDS_SERVICE")   -> 32 字节
iv()  = "xiaomi.com\0\0\0\0\0\0"            -> 16 字节（10 字节字面量 + 6 个 0x00）
enc(plain, String[] tag) = Base64(AES/CBC/PKCS5Padding)
dec(cipherB64, ivFromDb) = AES 解密 -> UTF8
```

`tag[0]` 写入**真正的 16 字节 IV 的 base64**，而不是 `"SE"`。
原因：实测上层把 `tag[0]` 当作 IV 直接写进 `password_record.stringIv` 列，写入 `"SE"` 会产生 2 字节的非法 IV。

### 二、回退点

encode 方法的四个失败分支统一接管：

1. `g() == false`（SE 未就绪）
2. `seEncryptData` 返回 null
3. 异常分支
4. 超时分支（`Future.get(1s)` 超时）

decode 方法的空结果 / 异常 / 超时分支回退到本地 AES 解密。
若第二个参数是合法 16 字节 base64，则作为 IV 使用；否则退回固定 `iv()`。

### 三、消除 `isXSpaceUserId` 崩溃

- `miui.cloud.os.MultiuserUtils.isXSpaceUserId(int)` → `false`（1.1.45 实际调用点）
- `XSpaceUserHandle.isXSpaceUserId(int)` → `false`
- `XSpaceUserHandle.isXSpaceUserHandle(...)` → `false`
- `r2.f.g()` / `r2.c.g()` → `0` / `false`（1.1.28 调用方兜底）

1.1.45 的调用方（`s2.a` / `s2.d`）不再整体改写，因其语义是 `isInMainSpace`，整体替换会误伤；
其内部对 `MultiuserUtils.isXSpaceUserId` 的调用已由第一项拦截。

## 工程结构

```
app/src/main/
├── AndroidManifest.xml                 label = HyperOS Passwords Fix
├── res/values/strings.xml
├── resources/META-INF/xposed/
│   ├── module.prop        minApiVersion=102 / targetApiVersion=102 / staticScope=true
│   ├── scope.list         com.miui.passwords
│   └── java_init.list     com.yg.mipasswordsfix.MainHook
└── java/com/yg/mipasswordsfix/
    ├── MainHook.java       extends XposedModule
    ├── TargetResolver.java 锚点解析 + 缓存
    └── DexScanner.java     零依赖 dex 扫描器
```

## 构建

```sh
./gradlew :app:assembleDebug
```

Gradle 9.4.1 + AGP 9.2.1 + JDK 17 + compileSdk 37。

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
dex scan: encode=x2.e(1 hits) decode=x2.e(1 hits)
resolved codec class: x2.e
hooked encode x2.e.b
hooked decode x2.e.a
hooked MultiuserUtils.isXSpaceUserId -> false
```

保存密码后：

```
encode tagLen=.. tagBefore=..
encode fallback -> local AES, plainLen=.. tagAfter=<16 字节 IV 的 base64>
```

## 注意

密钥为固定派生值、IV 为固定值，本机自洽（能存能读）。
不同设备间请勿直接拷贝 `privacyData.db`，走云端同步不受影响。
