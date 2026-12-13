# MIUI Passwords Fix (LSPosed 102)

OS4 密码管理（`com.miui.passwords`）无法保存密码的修复模块。

严格按原始方案实现，未做任何参数修改。

## 修复内容

### 一、本地 AES 加密（对应原方案 `Lw2/f`）

```
key() = SHA-256("MIUI_PASSWORDS_SERVICE")     -> 32 字节
iv()  = "xiaomi.com\0\0\0\0\0\0"              -> 16 字节（6 个 0）
enc(plain, String[] tag) = Base64(AES/CBC/PKCS5Padding)，成功写 tag[0]="SE"
dec(cipherB64) = AES 解密 -> UTF8
```

### 二、回退点（对应原方案 4 + 3 处）

`Lw2/e;->b()`（编码）的四个失败分支，全部回退到本地 AES：

1. `g() == false`（SE 未就绪）
2. `seEncryptData` 返回 null
3. 异常分支
4. 超时分支（`Future.get(1s)` 超时）

`Lw2/e;->a()`（解码）的空结果 / 异常 / 超时分支，回退到本地 AES 解密。

### 三、消除 `isXSpaceUserId` 崩溃

对应原方案 `r2/f.smali` 与 `r2/c.smali` 把 `myUserId() + isXSpaceUserId()` 替换为 `0`：

- `miui.securityspace.XSpaceUserHandle.isXSpaceUserId(I)` -> `false`
- `XSpaceUserHandle.isXSpaceUserHandle(...)` -> `false`
- `r2.f.g()` / `r2.c.g()` 返回 `0` / `false`（兜底）

## 实现方式

LSPosed hook，不改 APK、不改 `miui-framework.jar`。

- 作用域：仅 `com.miui.passwords`
- `b()` / `a()` 仅在「结果为 null / 抛异常」时接管，等价于在四个 `return null` 分支前插入 `Lw2/f` 调用并写入返回值

## 构建

推送到 GitHub 后由 Actions 自动构建，或手动触发 `workflow_dispatch`。

产物：
- `mipasswordsfix-debug` — debug APK
- `mipasswordsfix-release` — release APK（debug 密钥签名）

## 安装

1. 安装 APK
2. LSPosed 中启用模块，作用域勾选 **系统界面的 `com.miui.passwords`（密码管理）**
3. 强制停止「密码管理」后重新打开
4. `logcat | grep MiPasswordsFix` 可看到 fallback 日志

## 日志标签

```
MiPasswordsFix
```

成功回退时输出：

```
b() fallback -> local AES, plainLen=...
a() fallback -> local AES decode ok
hooked XSpaceUserHandle.isXSpaceUserId -> false
```

## 注意

密钥为固定派生值、IV 为固定值，本机自洽（能存能读）。
不同设备间请勿直接拷贝 `privacyData.db`，走云端同步不受影响。
