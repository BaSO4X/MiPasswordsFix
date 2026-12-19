package com.yg.mipasswordsfix;

import android.util.Base64;
import android.util.Log;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import io.github.libxposed.api.XposedInterface;
import io.github.libxposed.api.XposedModule;
import io.github.libxposed.api.XposedModuleInterface;

/**
 * MIUI Passwords Fix —— libxposed API 102 原生模块。
 *
 * 一. 本地 AES（对应原方案 Lw2/f）
 *   key() = SHA-256("MIUI_PASSWORDS_SERVICE")  -> 32 字节
 *   iv()  = "xiaomi.com\0\0\0\0\0\0"           -> 16 字节（6 个 0）
 *   enc(plain, String[] tag) = Base64(AES/CBC/PKCS5Padding)
 *   dec(cipherB64, ivFromDb) = AES 解密 -> UTF8
 *
 * 二. 回退点
 *   Lw2/e;->b(String, String[]) 的失败分支（g()==false / 返回 null / 异常 / 超时）
 *     统一接管为 enc()。
 *   Lw2/e;->a(String, String) 的空结果 / 异常 / 超时分支统一接管为 dec()。
 *
 * 三. 消除 isXSpaceUserId 崩溃
 *   XSpaceUserHandle.isXSpaceUserId(int) -> false
 *   XSpaceUserHandle.isXSpaceUserHandle(...) -> false
 *   r2.f.g() / r2.c.g() -> 0 / false
 *
 * 注：tag[0] 写入真正的 16 字节 IV base64（而不是 "SE"），
 *     因为实测上层把 tag[0] 当作 IV 存进了 password_record.stringIv 列。
 */
public final class MainHook extends XposedModule {

    private static final String TAG = "MiPasswordsFix";
    private static final String TARGET_PACKAGE = "com.miui.passwords";

    @Override
    public void onModuleLoaded(ModuleLoadedParam param) {
        log(Log.INFO, TAG, "module loaded, process=" + param.getProcessName());
    }

    @Override
    public void onPackageReady(PackageReadyParam param) {
        if (!param.isFirstPackage()) return;
        if (!TARGET_PACKAGE.equals(param.getPackageName())) return;

        log(Log.INFO, TAG, "package ready: " + param.getPackageName());
        ClassLoader cl = param.getClassLoader();

        hookEncode(cl);
        hookDecode(cl);
        hookXSpace(cl);
    }

    @Override
    public void onPackageLoaded(PackageLoadedParam param) {
        // no-op
    }

    // ------------------------------------------------------------------
    // 本地 AES（对应原方案 Lw2/f）
    // ------------------------------------------------------------------

    private static byte[] key() throws Exception {
        return MessageDigest.getInstance("SHA-256")
                .digest("MIUI_PASSWORDS_SERVICE".getBytes(StandardCharsets.UTF_8));
    }

    /**
     * "xiaomi.com" 共 10 字节 + 6 个 0x00 = 16 字节。
     */
    private static byte[] iv() {
        byte[] out = new byte[16];
        byte[] b = "xiaomi.com".getBytes(StandardCharsets.UTF_8);
        System.arraycopy(b, 0, out, 0, Math.min(b.length, 10));
        return out;
    }

    /**
     * 对应原方案 Lw2/f;->enc(plain, tag)。
     * tag[0] 写入 16 字节 IV 的 base64（实测上层把它当 IV 存库）。
     */
    private static String enc(String plain, String[] tag) {
        try {
            byte[] ivBytes = iv();
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key(), "AES"),
                    new IvParameterSpec(ivBytes));
            byte[] ct = cipher.doFinal(plain.getBytes(StandardCharsets.UTF_8));
            String b64 = Base64.encodeToString(ct, Base64.NO_WRAP);
            if (tag != null && tag.length > 0) {
                tag[0] = Base64.encodeToString(ivBytes, Base64.NO_WRAP);
            }
            return b64;
        } catch (Throwable t) {
            Log.w(TAG, "enc failed", t);
            return null;
        }
    }

    /**
     * 对应原方案 Lw2/f;->dec(cipherB64)。
     * IV 优先使用调用方传入的 IV（a() 的第二个参数，若为合法 16 字节），否则用固定 iv()。
     */
    private static String dec(String cipherB64, byte[] ivFromDb) {
        try {
            byte[] ct = Base64.decode(cipherB64, Base64.NO_WRAP);
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key(), "AES"),
                    new IvParameterSpec(ivFromDb != null ? ivFromDb : iv()));
            return new String(cipher.doFinal(ct), StandardCharsets.UTF_8);
        } catch (Throwable t) {
            Log.w(TAG, "dec failed", t);
            return null;
        }
    }

    // ------------------------------------------------------------------
    // 一. w2.e.b(String, String[]) -> String
    // ------------------------------------------------------------------

    private void hookEncode(ClassLoader cl) {
        try {
            Class<?> cls = cl.loadClass("w2.e");
            Method m = cls.getDeclaredMethod("b", String.class, String[].class);
            m.setAccessible(true);

            hook(m).setExceptionMode(XposedInterface.ExceptionMode.PROTECTIVE).intercept(chain -> {
                Object result;
                try {
                    result = chain.proceed();
                } catch (Throwable thrown) {
                    // 异常分支：原方案回退 enc() 并吞掉异常
                    String plain = (String) chain.getArg(0);
                    String[] tag = (String[]) chain.getArg(1);
                    if (plain != null && !plain.isEmpty()) {
                        String out = enc(plain, tag);
                        if (out != null) {
                            log(Log.INFO, TAG, "b() exception fallback -> local AES");
                            return out;
                        }
                    }
                    throw thrown;
                }

                // 成功（SE 路径返回了密文）就放行
                if (result instanceof String && !((String) result).isEmpty()) {
                    return result;
                }

                // g()==false / seEncryptData 返回 null / 超时 都落到这里
                String plain = (String) chain.getArg(0);
                if (plain == null || plain.isEmpty()) return result;

                String[] tag = (String[]) chain.getArg(1);
                log(Log.INFO, TAG, "b() tagLen=" + (tag == null ? -1 : tag.length)
                        + " tagBefore=" + (tag == null ? "null" : String.join(",", tag)));

                String out = enc(plain, tag);
                if (out != null) {
                    log(Log.INFO, TAG, "b() fallback -> local AES, plainLen=" + plain.length()
                            + " tagAfter=" + (tag == null ? "null" : String.join(",", tag)));
                    return out;
                }
                return result;
            });

            log(Log.INFO, TAG, "hooked w2.e.b(String, String[])");
        } catch (Throwable t) {
            log(Log.WARN, TAG, "hook b() failed: " + t);
        }
    }

    // ------------------------------------------------------------------
    // 二. w2.e.a(String, String) -> String
    // ------------------------------------------------------------------

    private void hookDecode(ClassLoader cl) {
        try {
            Class<?> cls = cl.loadClass("w2.e");
            Method m = cls.getDeclaredMethod("a", String.class, String.class);
            m.setAccessible(true);

            hook(m).setExceptionMode(XposedInterface.ExceptionMode.PROTECTIVE).intercept(chain -> {
                String cipherB64 = (String) chain.getArg(0);
                if (cipherB64 == null || cipherB64.isEmpty()) {
                    return chain.proceed();
                }

                // a(String, String) 的第二个参数若是合法 16 字节 base64，则用其作为 IV
                String ivArg = (String) chain.getArg(1);
                byte[] ivBytes = null;
                if (ivArg != null && !ivArg.isEmpty()) {
                    try {
                        byte[] decoded = Base64.decode(ivArg, Base64.NO_WRAP);
                        if (decoded.length == 16) ivBytes = decoded;
                    } catch (Throwable ignored) {
                        // 不是合法 IV，忽略
                    }
                }

                Object result;
                try {
                    result = chain.proceed();
                } catch (Throwable thrown) {
                    String out = dec(cipherB64, ivBytes);
                    if (out != null) {
                        log(Log.INFO, TAG, "a() exception fallback -> local AES decode ok, ivFromArg="
                                + (ivBytes != null));
                        return out;
                    }
                    throw thrown;
                }

                if (result instanceof String && !((String) result).isEmpty()) {
                    return result;
                }

                String out = dec(cipherB64, ivBytes);
                if (out == null) return result;
                log(Log.INFO, TAG, "a() fallback -> local AES decode ok, ivFromArg=" + (ivBytes != null));
                return out;
            });

            log(Log.INFO, TAG, "hooked w2.e.a(String, String)");
        } catch (Throwable t) {
            log(Log.WARN, TAG, "hook a() failed: " + t);
        }
    }

    // ------------------------------------------------------------------
    // 三. 消除 isXSpaceUserId 崩溃
    // ------------------------------------------------------------------

    private void hookXSpace(ClassLoader cl) {
        // 1) 被调用方 XSpaceUserHandle.isXSpaceUserId(I)Z -> false
        try {
            Class<?> cls = cl.loadClass("miui.securityspace.XSpaceUserHandle");
            Method m = cls.getDeclaredMethod("isXSpaceUserId", int.class);
            m.setAccessible(true);
            hook(m).intercept(chain -> Boolean.FALSE);
            log(Log.INFO, TAG, "hooked XSpaceUserHandle.isXSpaceUserId -> false");
        } catch (Throwable t) {
            log(Log.WARN, TAG, "isXSpaceUserId absent, skip: " + t);
        }

        // 2) 兜底 XSpaceUserHandle.isXSpaceUserHandle(...) -> false
        try {
            Class<?> cls = cl.loadClass("miui.securityspace.XSpaceUserHandle");
            int count = 0;
            for (Method m : cls.getDeclaredMethods()) {
                if (!"isXSpaceUserHandle".equals(m.getName())) continue;
                if (m.getReturnType() != boolean.class) continue;
                m.setAccessible(true);
                hook(m).intercept(chain -> Boolean.FALSE);
                count++;
            }
            log(Log.INFO, TAG, "hooked XSpaceUserHandle.isXSpaceUserHandle x" + count + " -> false");
        } catch (Throwable t) {
            log(Log.WARN, TAG, "isXSpaceUserHandle absent, skip: " + t);
        }

        // 3) 调用方 r2.f.g() 与 r2.c.g() -> 0 / false
        for (String name : new String[]{"r2.f", "r2.c"}) {
            try {
                Class<?> cls = cl.loadClass(name);
                int hooked = 0;
                for (Method m : cls.getDeclaredMethods()) {
                    if (!"g".equals(m.getName())) continue;
                    Class<?> rt = m.getReturnType();
                    if (rt == boolean.class) {
                        m.setAccessible(true);
                        hook(m).intercept(chain -> Boolean.FALSE);
                        hooked++;
                    } else if (rt == int.class) {
                        m.setAccessible(true);
                        hook(m).intercept(chain -> Integer.valueOf(0));
                        hooked++;
                    }
                }
                log(Log.INFO, TAG, "hooked " + name + ".g() x" + hooked);
            } catch (Throwable t) {
                log(Log.WARN, TAG, name + ".g() absent, skip: " + t);
            }
        }
    }
}
