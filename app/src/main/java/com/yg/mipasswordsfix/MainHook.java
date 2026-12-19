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
 * MIUI Passwords Fix —— libxposed API 102 原生模块（动态适配版）。
 *
 * 混淆类名不再硬编码，而是通过 {@link TargetResolver} 用 dex 内的稳定字符串锚点定位。
 * 兼容 1.1.28（w2.e）与 1.1.45（x2.e），以及后续混淆重排的版本。
 *
 * 一. 本地 AES（对应原方案 Lw2/f）
 *   key() = SHA-256("MIUI_PASSWORDS_SERVICE")  -> 32 字节
 *   iv()  = "xiaomi.com\0\0\0\0\0\0"           -> 16 字节（6 个 0）
 *   enc(plain, String[] tag) = Base64(AES/CBC/PKCS5Padding)
 *   dec(cipherB64, ivFromDb) = AES 解密 -> UTF8
 *
 * 二. 回退点
 *   w2.e / x2.e 中签名 (String, String[]) -> String 的方法（encode）
 *   w2.e / x2.e 中签名 (String, String)  -> String 的方法（decode）
 *
 * 三. 消除 isXSpaceUserId 崩溃
 *   XSpaceUserHandle.isXSpaceUserId(int) -> false
 *   XSpaceUserHandle.isXSpaceUserHandle(...) -> false
 *   miui.cloud.os.MultiuserUtils.isXSpaceUserId(int) -> false（新版实际调用点）
 *   r2.f / r2.c / s2.a / s2.d 中 g() 等 -> 0 / false（兜底）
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

        TargetResolver.Targets targets = TargetResolver.resolve(cl);
        if (targets != null) {
            log(Log.INFO, TAG, "resolved codec class: " + targets.codecClass);
            hookCodec(cl, targets);
        } else {
            log(Log.WARN, TAG, "cannot resolve codec class; AES fallback disabled");
        }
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

    private static byte[] iv() {
        byte[] out = new byte[16];
        byte[] b = "xiaomi.com".getBytes(StandardCharsets.UTF_8);
        System.arraycopy(b, 0, out, 0, Math.min(b.length, 10));
        return out;
    }

    /** tag[0] 写入 16 字节 IV 的 base64（上层把它当 IV 存进 stringIv 列）。 */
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
    // encode / decode hook（按签名定位，不看方法名）
    // ------------------------------------------------------------------

    private void hookCodec(ClassLoader cl, TargetResolver.Targets targets) {
        try {
            Class<?> cls = cl.loadClass(targets.codecClass);
            Method encode = null;
            Method decode = null;
            for (Method m : cls.getDeclaredMethods()) {
                if (encode == null && m.getParameterCount() == 2
                        && m.getParameterTypes()[0] == String.class
                        && m.getParameterTypes()[1] == String[].class
                        && m.getReturnType() == String.class) {
                    encode = m;
                } else if (decode == null && m.getParameterCount() == 2
                        && m.getParameterTypes()[0] == String.class
                        && m.getParameterTypes()[1] == String.class
                        && m.getReturnType() == String.class) {
                    decode = m;
                }
            }
            if (encode != null) hookEncode(encode);
            else log(Log.WARN, TAG, "encode method not found in " + targets.codecClass);
            if (decode != null) hookDecode(decode);
            else log(Log.WARN, TAG, "decode method not found in " + targets.codecClass);
        } catch (Throwable t) {
            log(Log.WARN, TAG, "hook codec failed: " + t);
        }
    }

    private void hookEncode(Method m) {
        try {
            m.setAccessible(true);
            hook(m).setExceptionMode(XposedInterface.ExceptionMode.PROTECTIVE).intercept(chain -> {
                Object result;
                try {
                    result = chain.proceed();
                } catch (Throwable thrown) {
                    String plain = (String) chain.getArg(0);
                    String[] tag = (String[]) chain.getArg(1);
                    if (plain != null && !plain.isEmpty()) {
                        String out = enc(plain, tag);
                        if (out != null) {
                            log(Log.INFO, TAG, "encode exception fallback -> local AES");
                            return out;
                        }
                    }
                    throw thrown;
                }

                if (result instanceof String && !((String) result).isEmpty()) {
                    return result;
                }

                String plain = (String) chain.getArg(0);
                if (plain == null || plain.isEmpty()) return result;

                String[] tag = (String[]) chain.getArg(1);
                log(Log.INFO, TAG, "encode tagLen=" + (tag == null ? -1 : tag.length)
                        + " tagBefore=" + (tag == null ? "null" : String.join(",", tag)));

                String out = enc(plain, tag);
                if (out != null) {
                    log(Log.INFO, TAG, "encode fallback -> local AES, plainLen=" + plain.length()
                            + " tagAfter=" + (tag == null ? "null" : String.join(",", tag)));
                    return out;
                }
                return result;
            });
            log(Log.INFO, TAG, "hooked encode " + m.getDeclaringClass().getName() + "." + m.getName());
        } catch (Throwable t) {
            log(Log.WARN, TAG, "hook encode failed: " + t);
        }
    }

    private void hookDecode(Method m) {
        try {
            m.setAccessible(true);
            hook(m).setExceptionMode(XposedInterface.ExceptionMode.PROTECTIVE).intercept(chain -> {
                String cipherB64 = (String) chain.getArg(0);
                if (cipherB64 == null || cipherB64.isEmpty()) {
                    return chain.proceed();
                }

                String ivArg = (String) chain.getArg(1);
                byte[] ivBytes = null;
                if (ivArg != null && !ivArg.isEmpty()) {
                    try {
                        byte[] decoded = Base64.decode(ivArg, Base64.NO_WRAP);
                        if (decoded.length == 16) ivBytes = decoded;
                    } catch (Throwable ignored) {
                    }
                }

                Object result;
                try {
                    result = chain.proceed();
                } catch (Throwable thrown) {
                    String out = dec(cipherB64, ivBytes);
                    if (out != null) {
                        log(Log.INFO, TAG, "decode exception fallback -> local AES decode ok, ivFromArg="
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
                log(Log.INFO, TAG, "decode fallback -> local AES decode ok, ivFromArg=" + (ivBytes != null));
                return out;
            });
            log(Log.INFO, TAG, "hooked decode " + m.getDeclaringClass().getName() + "." + m.getName());
        } catch (Throwable t) {
            log(Log.WARN, TAG, "hook decode failed: " + t);
        }
    }

    // ------------------------------------------------------------------
    // 三. 消除 isXSpaceUserId 崩溃
    // ------------------------------------------------------------------

    private void hookXSpace(ClassLoader cl) {
        // 1) 框架方法：miui.cloud.os.MultiuserUtils.isXSpaceUserId(int) -> false
        //    这是新版（1.1.45）实际调用点，且属于框架层、不会随 APK 混淆变化
        try {
            Class<?> cls = cl.loadClass("miui.cloud.os.MultiuserUtils");
            for (Method m : cls.getDeclaredMethods()) {
                if ("isXSpaceUserId".equals(m.getName()) && m.getParameterCount() == 1
                        && m.getParameterTypes()[0] == int.class && m.getReturnType() == boolean.class) {
                    m.setAccessible(true);
                    hook(m).intercept(chain -> Boolean.FALSE);
                    log(Log.INFO, TAG, "hooked MultiuserUtils.isXSpaceUserId -> false");
                }
            }
        } catch (Throwable t) {
            log(Log.WARN, TAG, "MultiuserUtils hook failed: " + t);
        }

        // 2) XSpaceUserHandle.isXSpaceUserId(int) -> false
        try {
            Class<?> cls = cl.loadClass("miui.securityspace.XSpaceUserHandle");
            Method m = cls.getDeclaredMethod("isXSpaceUserId", int.class);
            m.setAccessible(true);
            hook(m).intercept(chain -> Boolean.FALSE);
            log(Log.INFO, TAG, "hooked XSpaceUserHandle.isXSpaceUserId -> false");
        } catch (Throwable t) {
            log(Log.WARN, TAG, "XSpaceUserHandle.isXSpaceUserId hook skipped: " + t);
        }

        // 3) XSpaceUserHandle.isXSpaceUserHandle(...) -> false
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
            log(Log.WARN, TAG, "XSpaceUserHandle.isXSpaceUserHandle hook skipped: " + t);
        }

        // 4) 已知历史调用方类兜底：r2.f / r2.c（1.1.28）。
        //    1.1.45 的调用方 s2.a / s2.d 不再整体改写其 g()/m()（语义是 isInMainSpace，替换会误伤），
        //    其内部对 MultiuserUtils.isXSpaceUserId 的调用已由上面第 1 步拦截。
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
                if (hooked > 0) log(Log.INFO, TAG, "hooked " + name + ".g() x" + hooked);
            } catch (Throwable t) {
                // 旧版类名；1.1.45 已重命名，缺席属正常
            }
        }
    }
}
