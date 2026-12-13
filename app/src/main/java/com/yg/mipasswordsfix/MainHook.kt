package com.yg.mipasswordsfix

import android.util.Base64
import de.robv.android.xposed.IXposedHookLoadPackage
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.XposedHelpers
import de.robv.android.xposed.callbacks.XC_LoadPackage
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * 完全按照原方案实现：
 *
 * 一. 本地 AES
 *   key() = SHA-256("MIUI_PASSWORDS_SERVICE")  -> 32 字节
 *   iv()  = "xiaomi.com\0\0\0\0\0\0"           -> 16 字节（6 个 0）
 *   enc(plain, String[] tag) = Base64(AES/CBC/PKCS5Padding)，成功写 tag[0]="SE"
 *   dec(cipherB64) = AES 解密 -> UTF8
 *
 * 二. Lw2/e;->b() 的 4 个失败分支全部回退到 Lw2/f;->enc
 *      1) g()==false（SE 未就绪）—— 返回 null
 *      2) seEncryptData 返回 null  —— 返回 null
 *      3) 异常分支                —— 返回 null
 *      4) 超时分支                —— 返回 null
 *    Lw2/e;->a() 的空结果/异常/超时分支回退到 Lw2/f;->dec
 *
 * 三. r2/f;->g() 与 r2/c 的 myUserId()+isXSpaceUserId() 替换为 0
 *
 * 实现方式：LSPosed hook。b()/a() 只在"结果为 null 或抛异常"时接管，
 * 等价于在四个 return null 分支前插入 Lw2/f 调用并把返回值放进 v0。
 */
class MainHook : IXposedHookLoadPackage {

    companion object {
        private const val TAG = "MiPasswordsFix"
        private const val TARGET_PKG = "com.miui.passwords"

        /** 对应原方案 Lw2/f;->key() */
        private fun key(): ByteArray =
            MessageDigest.getInstance("SHA-256")
                .digest("MIUI_PASSWORDS_SERVICE".toByteArray(Charsets.UTF_8))

        /** 对应原方案 Lw2/f;->iv()：'xiaomi.com' 共 10 字节 + 6 个 0x00 = 16 字节 */
        private fun iv(): ByteArray {
            val s = "xiaomi.com"
            val out = ByteArray(16)
            val b = s.toByteArray(Charsets.UTF_8)
            System.arraycopy(b, 0, out, 0, minOf(b.size, 10))
            // 后面 6 字节保持 0x00
            return out
        }

        /** 对应原方案 Lw2/f;->enc(plain, tag)：成功写 tag[0]="SE" */
        fun enc(plain: String, tag: Array<String>?): String? = try {
            val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(key(), "AES"),
                IvParameterSpec(iv())
            )
            val ct = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
            val b64 = Base64.encodeToString(ct, Base64.NO_WRAP)
            tag?.let { if (it.isNotEmpty()) it[0] = "SE" }
            b64
        } catch (t: Throwable) {
            log("enc failed: $t")
            null
        }

        /** 对应原方案 Lw2/f;->dec(cipherB64) */
        fun dec(cipherB64: String): String? = try {
            val ct = Base64.decode(cipherB64, Base64.NO_WRAP)
            val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(key(), "AES"),
                IvParameterSpec(iv())
            )
            String(cipher.doFinal(ct), Charsets.UTF_8)
        } catch (t: Throwable) {
            log("dec failed: $t")
            null
        }

        private fun log(msg: String) = XposedBridge.log("[$TAG] $msg")

        private fun logErr(msg: String, t: Throwable) {
            XposedBridge.log("[$TAG] $msg")
            XposedBridge.log(t)
        }
    }

    override fun handleLoadPackage(lpparam: XC_LoadPackage.LoadPackageParam) {
        if (lpparam.packageName != TARGET_PKG) return
        log("loaded in ${lpparam.packageName}, fixing…")

        hookEncode(lpparam)
        hookDecode(lpparam)
        hookXSpace(lpparam)
    }

    /**
     * 一. Lw2/e;->b(String, String[]) -> String
     * 原方法内四个失败分支都是 return null，这里统一接管。
     */
    private fun hookEncode(lpparam: XC_LoadPackage.LoadPackageParam) {
        try {
            XposedHelpers.findAndHookMethod(
                "w2.e",
                lpparam.classLoader,
                "b",
                String::class.java,
                Array<String>::class.java,
                object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        // 成功（SE 路径返回了密文）就放行
                        val ret = param.result as? String
                        if (!ret.isNullOrEmpty()) return

                        val plain = param.args.getOrNull(0) as? String
                        if (plain.isNullOrEmpty()) return

                        @Suppress("UNCHECKED_CAST")
                        val tag = param.args.getOrNull(1) as? Array<String>

                        // 回退到 Lw2/f;->enc
                        val out = enc(plain, tag)
                        if (out != null) {
                            param.result = out
                            log("b() fallback -> local AES, plainLen=${plain.length}")
                        }
                    }

                    override fun afterHookedMethodThrows(param: MethodHookParam) {
                        // 异常分支：原方案里抛异常也回退
                        val plain = param.args.getOrNull(0) as? String ?: return
                        @Suppress("UNCHECKED_CAST")
                        val tag = param.args.getOrNull(1) as? Array<String>
                        val out = enc(plain, tag) ?: return
                        param.result = out
                        param.throwable = null
                        log("b() exception fallback -> local AES")
                    }
                }
            )
        } catch (t: Throwable) {
            logErr("hook b() failed", t)
        }
    }

    /**
     * Lw2/e;->a(String, String) -> String  解码
     * 空结果 / 异常 / 超时 都回退到 Lw2/f;->dec
     */
    private fun hookDecode(lpparam: XC_LoadPackage.LoadPackageParam) {
        try {
            XposedHelpers.findAndHookMethod(
                "w2.e",
                lpparam.classLoader,
                "a",
                String::class.java,
                String::class.java,
                object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        val ret = param.result as? String
                        if (!ret.isNullOrEmpty()) return

                        val cipherB64 = param.args.getOrNull(0) as? String
                        if (cipherB64.isNullOrEmpty()) return

                        val out = dec(cipherB64) ?: return
                        param.result = out
                        log("a() fallback -> local AES decode ok")
                    }

                    override fun afterHookedMethodThrows(param: MethodHookParam) {
                        val cipherB64 = param.args.getOrNull(0) as? String ?: return
                        val out = dec(cipherB64) ?: return
                        param.result = out
                        param.throwable = null
                        log("a() exception fallback -> local AES decode ok")
                    }
                }
            )
        } catch (t: Throwable) {
            logErr("hook a() failed", t)
        }
    }

    /**
     * 二. 消除 isXSpaceUserId 崩溃
     *    r2/f;->g() 里 myUserId()+isXSpaceUserId() -> 0
     *    r2/c 同款位置 -> 0
     *
     * LSP 层面等价做法：把 XSpaceUserHandle.isXSpaceUserId(int) 直接返回 false，
     * 以及让 XSpaceUserHandle.isXSpaceUserHandle(...) 返回 false，
     * 使调用方拿到的永远是"非应用分身/主用户"。
     */
    private fun hookXSpace(lpparam: XC_LoadPackage.LoadPackageParam) {
        // 1) isXSpaceUserId(I)Z -> false
        try {
            XposedHelpers.findAndHookMethod(
                "miui.securityspace.XSpaceUserHandle",
                lpparam.classLoader,
                "isXSpaceUserId",
                Int::class.javaPrimitiveType,
                object : XC_MethodHook() {
                    override fun beforeHookedMethod(param: MethodHookParam) {
                        param.result = false
                    }
                }
            )
            log("hooked XSpaceUserHandle.isXSpaceUserId -> false")
        } catch (t: Throwable) {
            logErr("hook isXSpaceUserId failed (may be absent, ignore)", t)
        }

        // 2) 兜底：整个 isXSpaceUserHandle 也返回 false
        try {
            XposedBridge.hookAllMethods(
                lpparam.classLoader.loadClass("miui.securityspace.XSpaceUserHandle"),
                "isXSpaceUserHandle",
                object : XC_MethodHook() {
                    override fun beforeHookedMethod(param: MethodHookParam) {
                        param.result = false
                    }
                }
            )
            log("hooked XSpaceUserHandle.isXSpaceUserHandle -> false")
        } catch (t: Throwable) {
            logErr("hook isXSpaceUserHandle failed (ignore)", t)
        }

        // 3) 直接兜 r2/f;->g() 与 r2/c 的同类方法，防止上面两条路径都没命中
        for (cls in listOf("r2.f", "r2.c")) {
            try {
                val c = lpparam.classLoader.loadClass(cls)
                XposedBridge.hookAllMethods(c, "g", object : XC_MethodHook() {
                    override fun beforeHookedMethod(param: MethodHookParam) {
                        if (param.method.returnType == Boolean::class.javaPrimitiveType) {
                            param.result = false
                        } else if (param.method.returnType == Int::class.javaPrimitiveType) {
                            param.result = 0
                        }
                    }
                })
                log("hooked $cls.g() -> 0/false")
            } catch (t: Throwable) {
                logErr("hook $cls.g() failed (ignore)", t)
            }
        }
    }
}
