package com.yg.mipasswordsfix

import android.util.Base64
import de.robv.android.xposed.IXposedHookLoadPackage
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.XposedHelpers
import de.robv.android.xposed.callbacks.XC_LoadPackage
import java.lang.reflect.Method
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
            val out = ByteArray(16)
            val b = "xiaomi.com".toByteArray(Charsets.UTF_8)
            System.arraycopy(b, 0, out, 0, minOf(b.size, 10))
            return out
        }

        /** 对应原方案 Lw2/f;->enc(plain, tag)
         *
         * 【必须修正】原方案写 tag[0]="SE"，但实测上层把 tag[0] 直接当成 IV
         * 存进了 password_record.stringIv 列，导致库中出现 stringIv='SE'（2 字节，
         * AES 需要 16 字节），云端下载的条目全部无法校验/落地。
         * 因此这里把 tag[0] 写成真正的 16 字节 IV 的 base64，而不是 "SE"。
         */
        fun enc(plain: String, tag: Array<String>?): String? = try {
            val ivBytes = iv()
            val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(key(), "AES"),
                IvParameterSpec(ivBytes)
            )
            val ct = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
            val b64 = Base64.encodeToString(ct, Base64.NO_WRAP)
            // tag[0] 必须是可以直接当 IV 用的 16 字节 base64
            tag?.let {
                if (it.isNotEmpty()) it[0] = Base64.encodeToString(ivBytes, Base64.NO_WRAP)
            }
            b64
        } catch (t: Throwable) {
            log("enc failed: $t")
            null
        }

        /** 对应原方案 Lw2/f;->dec(cipherB64)
         *
         * IV 优先使用库里的 stringIv 列（通过 hook a() 时无法直接取到，
         * 因此这里先按固定 iv() 解，失败再尝试其它策略）。
         */
        fun dec(cipherB64: String, ivFromDb: ByteArray? = null): String? = try {
            val ct = Base64.decode(cipherB64, Base64.NO_WRAP)
            val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(key(), "AES"),
                IvParameterSpec(ivFromDb ?: iv())
            )
            String(cipher.doFinal(ct), Charsets.UTF_8)
        } catch (t: Throwable) {
            log("dec failed: $t")
            null
        }

        private fun log(msg: String) = XposedBridge.log("[$TAG] $msg")

        private fun logErr(msg: String, t: Throwable) {
            XposedBridge.log("[$TAG] $msg: $t")
        }

        /** XposedBridge 82 没有 afterHookedMethodThrows，用 method.getReturnType 判断 */
        private fun returnTypeOf(param: XC_MethodHook.MethodHookParam): Class<*>? =
            (param.method as? Method)?.returnType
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
     * 原方法内四个失败分支都是 return null，这里统一接管：
     *   - 结果为 null/空  -> 回退 enc()
     *   - 方法抛异常      -> 回退 enc() 并吞掉异常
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
                        // 异常分支（原方案第 3 类失败）
                        val thrown = param.throwable
                        if (thrown != null) {
                            val plain = param.args.getOrNull(0) as? String
                            @Suppress("UNCHECKED_CAST")
                            val tag = param.args.getOrNull(1) as? Array<String>
                            val out = if (plain.isNullOrEmpty()) null else enc(plain, tag)
                            if (out != null) {
                                param.result = out
                                param.throwable = null
                                log("b() exception fallback -> local AES")
                            } else {
                                logErr("b() exception, enc failed", thrown)
                            }
                            return
                        }

                        // 成功（SE 路径返回了密文）就放行
                        val ret = param.result as? String
                        if (!ret.isNullOrEmpty()) return

                        // g()==false / seEncryptData==null / timeout 都落到这里
                        val plain = param.args.getOrNull(0) as? String
                        if (plain.isNullOrEmpty()) return

                        @Suppress("UNCHECKED_CAST")
                        val tag = param.args.getOrNull(1) as? Array<String>
                        log("b() tagLen=${tag?.size} tagBefore=${tag?.joinToString(",")}")

                        val out = enc(plain, tag)
                        if (out != null) {
                            param.result = out
                            log("b() fallback -> local AES, plainLen=${plain.length} tagAfter=${tag?.joinToString(",")}")
                        }
                    }
                }
            )
            log("hooked w2.e.b(String, String[])")
        } catch (t: Throwable) {
            logErr("hook b() failed", t)
        }
    }

    /**
     * Lw2/e;->a(String, String) -> String  解码
     * 空结果 / 异常 / 超时 都回退到 dec()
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
                        val thrown = param.throwable
                        val cipherB64 = param.args.getOrNull(0) as? String
                        if (cipherB64.isNullOrEmpty()) return

                        // a(String, String) 的第二个参数大概率是 IV（base64），
                        // 优先用它解密；拿不到或不合法再退回固定 iv()
                        val ivArg = param.args.getOrNull(1) as? String
                        val ivBytes = try {
                            if (!ivArg.isNullOrEmpty()) {
                                Base64.decode(ivArg, Base64.NO_WRAP)
                                    .takeIf { it.size == 16 }
                            } else null
                        } catch (t: Throwable) {
                            null
                        }

                        if (thrown != null) {
                            val out = dec(cipherB64, ivBytes)
                            if (out != null) {
                                param.result = out
                                param.throwable = null
                                log("a() exception fallback -> local AES decode ok, ivFromArg=${ivBytes != null}")
                            } else {
                                logErr("a() exception, dec failed", thrown)
                            }
                            return
                        }

                        val ret = param.result as? String
                        if (!ret.isNullOrEmpty()) return

                        val out = dec(cipherB64, ivBytes) ?: return
                        param.result = out
                        log("a() fallback -> local AES decode ok, ivFromArg=${ivBytes != null}")
                    }
                }
            )
            log("hooked w2.e.a(String, String)")
        } catch (t: Throwable) {
            logErr("hook a() failed", t)
        }
    }

    /**
     * 二. 消除 isXSpaceUserId 崩溃
     *    r2/f;->g() 里 myUserId()+isXSpaceUserId() -> 0
     *    r2/c 同款位置 -> 0
     */
    private fun hookXSpace(lpparam: XC_LoadPackage.LoadPackageParam) {
        // 1) 直接拦被调用方 isXSpaceUserId(I)Z -> false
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
            log("isXSpaceUserId absent, skip ($t)")
        }

        // 2) 兜底 isXSpaceUserHandle(...) -> false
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
            log("isXSpaceUserHandle absent, skip ($t)")
        }

        // 3) 拦调用方 r2/f.g() 与 r2/c.g()
        for (cls in listOf("r2.f", "r2.c")) {
            try {
                val c = lpparam.classLoader.loadClass(cls)
                XposedBridge.hookAllMethods(c, "g", object : XC_MethodHook() {
                    override fun beforeHookedMethod(param: MethodHookParam) {
                        val rt = returnTypeOf(param) ?: return
                        when (rt) {
                            java.lang.Boolean.TYPE -> param.result = false
                            java.lang.Integer.TYPE -> param.result = 0
                        }
                    }
                })
                log("hooked $cls.g()")
            } catch (t: Throwable) {
                log("$cls.g() absent, skip ($t)")
            }
        }
    }
}
