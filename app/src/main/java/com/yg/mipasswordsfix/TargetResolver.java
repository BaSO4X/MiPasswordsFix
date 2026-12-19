package com.yg.mipasswordsfix;

import android.util.Log;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import io.github.libxposed.api.XposedInterface;

/**
 * 动态解析 MiuiPasswords 中的目标类/方法：按 dex 内的稳定字符串锚点定位，
 * 不依赖混淆后的类名，版本升级（混淆重排）后仍能命中。
 *
 * 锚点选择依据（实测 1.1.28 / 1.1.45 均存在且字节码一致）：
 *
 *   encode 方法所在类：包含字符串
 *     "base6AesEncode: SEProtector not ready"
 *     "base6AesEncode: seEncryptData returned null"
 *   其方法签名为 (Ljava/lang/String;[Ljava/lang/String;)Ljava/lang/String;
 *
 *   decode 方法：同类中签名
 *     (Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;
 *   对应日志 "base6AesDecode Failed"
 *
 * 兜底：若锚点扫描失败（例如未来版本删掉了日志字符串），退回尝试
 * 已知的历史类名 x2.e / w2.e。
 */
final class TargetResolver {

    private static final String TAG = "MiPasswordsFix";
    private static final int CACHE_SCHEMA = 1;

    /** 解析结果：混淆类名 + 该类中 b/a 两个方法所在类。 */
    static final class Targets {
        final String codecClass;          // 例如 x2.e
        final String encodeDesc;
        final String decodeDesc;

        Targets(String codecClass, String encodeDesc, String decodeDesc) {
            this.codecClass = codecClass;
            this.encodeDesc = encodeDesc;
            this.decodeDesc = decodeDesc;
        }
    }

    private TargetResolver() {}

    /** 锚点字符串（dex 内常量，混淆不会改）。 */
    private static final String ANCHOR_ENCODE_READY =
            "base6AesEncode: SEProtector not ready";
    private static final String ANCHOR_ENCODE_NULL =
            "base6AesEncode: seEncryptData returned null";
    private static final String ANCHOR_DECODE_TIMEOUT =
            "base6AesDecode timeout";
    private static final String ANCHOR_DECODE_READY =
            "base6AesDecode: SEProtector not ready";

    private static final String DESC_ENCODE =
            "(Ljava/lang/String;[Ljava/lang/String;)Ljava/lang/String;";
    private static final String DESC_DECODE =
            "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;";

    /**
     * 解析目标。优先读缓存（按 APK 指纹校验），否则扫描 dex。
     */
    static Targets resolve(ClassLoader cl) {
        File apk = locateApk(cl);
        if (apk != null) {
            String[] cached = loadCache(apk);
            if (cached != null) {
                Log.i(TAG, "targets from cache: " + cached[0]);
                return new Targets(cached[0], DESC_ENCODE, DESC_DECODE);
            }
        }

        Targets scanned = scan(apk);
        if (scanned != null) {
            saveCache(apk, scanned.codecClass);
            return scanned;
        }

        // 锚点扫描失败时的历史类名兜底（1.1.45 -> x2.e，1.1.28 -> w2.e）
        for (String legacy : new String[]{"x2.e", "w2.e"}) {
            try {
                Class<?> c = cl.loadClass(legacy);
                boolean hasEncode = false, hasDecode = false;
                for (java.lang.reflect.Method m : c.getDeclaredMethods()) {
                    if ("b".equals(m.getName())
                            && DESC_ENCODE.equals(descriptorOf(m))) hasEncode = true;
                    if ("a".equals(m.getName())
                            && DESC_DECODE.equals(descriptorOf(m))) hasDecode = true;
                }
                if (hasEncode && hasDecode) {
                    Log.w(TAG, "anchor scan failed, using legacy class " + legacy);
                    return new Targets(legacy, DESC_ENCODE, DESC_DECODE);
                }
            } catch (Throwable ignored) {
                // legacy name not present
            }
        }
        return null;
    }

    private static String descriptorOf(java.lang.reflect.Method m) {
        StringBuilder sb = new StringBuilder("(");
        for (Class<?> p : m.getParameterTypes()) {
            sb.append(descriptorOfClass(p));
        }
        sb.append(')').append(descriptorOfClass(m.getReturnType()));
        return sb.toString();
    }

    private static String descriptorOfClass(Class<?> c) {
        if (c.isPrimitive()) {
            if (c == int.class) return "I";
            if (c == boolean.class) return "Z";
            if (c == long.class) return "J";
            if (c == void.class) return "V";
            return c.getName();
        }
        return "L" + c.getName().replace('.', '/') + ";";
    }

    /**
     * 用 DexScanner 按锚点字符串扫描 APK 的 classes*.dex。
     * 找到包含 ANCHOR_ENCODE_* 的方法所属类，再在其中找签名匹配的 encode/decode。
     */
    private static Targets scan(File apk) {
        if (apk == null) return null;
        try {
            List<DexScanner.Query> queries = new ArrayList<>();
            // encode 方法所在类：日志 "base6AesEncode: SEProtector not ready" 与
            // "base6AesEncode: seEncryptData returned null" 都在 b() 中出现
            queries.add(DexScanner.Query.byStrings(
                    "encode",
                    DESC_ENCODE,
                    true,
                    ANCHOR_ENCODE_READY,
                    ANCHOR_ENCODE_NULL));
            // decode 方法所在类：日志 "base6AesDecode timeout" 出现在 a() 中
            queries.add(DexScanner.Query.byStrings(
                    "decode",
                    DESC_DECODE,
                    true,
                    ANCHOR_DECODE_TIMEOUT));

            DexScanner.ScanResult r = DexScanner.scanApk(apk, queries, List.of(), null);
            List<DexScanner.MethodRef> enc = r.matchedMethods().get("encode");
            List<DexScanner.MethodRef> dec = r.matchedMethods().get("decode");

            String encodeClass = enc != null && !enc.isEmpty() ? enc.get(0).className() : null;
            String decodeClass = dec != null && !dec.isEmpty() ? dec.get(0).className() : null;

            Log.i(TAG, "dex scan: encode=" + (encodeClass == null ? "?" : encodeClass)
                    + "(" + (enc == null ? 0 : enc.size()) + " hits)"
                    + " decode=" + (decodeClass == null ? "?" : decodeClass)
                    + "(" + (dec == null ? 0 : dec.size()) + " hits)");

            if (encodeClass != null && encodeClass.equals(decodeClass)) {
                return new Targets(encodeClass, DESC_ENCODE, DESC_DECODE);
            }
            if (encodeClass != null) {
                // decode 与 encode 应同类；若 decode 未命中，仍返回 encode 类（decode 用固定签名）
                return new Targets(encodeClass, DESC_ENCODE, DESC_DECODE);
            }
            return null;
        } catch (IOException e) {
            Log.w(TAG, "dex scan failed: " + e);
            return null;
        } catch (Throwable t) {
            Log.w(TAG, "dex scan error: " + t);
            return null;
        }
    }

    // ---------------- APK 定位（反射 BaseDexClassLoader） ----------------

    private static File locateApk(ClassLoader cl) {
        try {
            Class<?> base = Class.forName("dalvik.system.BaseDexClassLoader");
            if (!base.isInstance(cl)) return null;
            java.lang.reflect.Field f = base.getDeclaredField("pathList");
            f.setAccessible(true);
            Object pathList = f.get(cl);
            if (pathList == null) return null;
            java.lang.reflect.Field ef = pathList.getClass().getDeclaredField("dexElements");
            ef.setAccessible(true);
            Object[] elements = (Object[]) ef.get(pathList);
            if (elements == null) return null;
            File fallback = null;
            for (Object e : elements) {
                File file = elementFile(e);
                if (file == null || !file.isFile() || !file.getName().endsWith(".apk")) continue;
                String p = file.getAbsolutePath();
                if (p.contains("MiuiPasswords") || p.contains("com.miui.passwords")) return file;
                if (fallback == null) fallback = file;
            }
            if (fallback != null) return fallback;
        } catch (Throwable ignored) {
        }
        // 兜底：固定安装路径
        File known = new File("/product/app/MiuiPasswords/MiuiPasswords.apk");
        if (known.isFile()) return known;
        return null;
    }

    private static File elementFile(Object element) {
        try {
            java.lang.reflect.Field pf = element.getClass().getDeclaredField("path");
            pf.setAccessible(true);
            Object v = pf.get(element);
            if (v instanceof File) return (File) v;
        } catch (Throwable ignored) {
        }
        try {
            java.lang.reflect.Field df = element.getClass().getDeclaredField("dexFile");
            df.setAccessible(true);
            Object dex = df.get(element);
            if (dex != null) {
                java.lang.reflect.Field nf = dex.getClass().getDeclaredField("mFileName");
                nf.setAccessible(true);
                Object n = nf.get(dex);
                if (n instanceof String) return new File((String) n);
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    // ---------------- 缓存（按 APK 路径+大小+修改时间校验） ----------------

    private static File cacheFile() {
        // 模块自己的缓存目录：用系统提供的模块 app data? 在目标进程里不可写。
        // 用固定受控路径 /data/local/tmp（root 环境可写），失败则每次重扫（几十毫秒，可接受）。
        return new File("/data/local/tmp/mipasswordsfix_targets.properties");
    }

    private static String fingerprint(File apk) {
        return CACHE_SCHEMA + "|" + apk.getAbsolutePath() + "|" + apk.length() + "|" + apk.lastModified();
    }

    private static String[] loadCache(File apk) {
        try {
            if (apk == null) return null;
            File f = cacheFile();
            if (!f.isFile()) return null;
            java.util.Properties p = new java.util.Properties();
            try (java.io.FileInputStream in = new java.io.FileInputStream(f)) {
                p.load(in);
            }
            if (!fingerprint(apk).equals(p.getProperty("fingerprint"))) return null;
            String cls = p.getProperty("codecClass");
            if (cls == null || cls.isEmpty()) return null;
            return new String[]{cls};
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void saveCache(File apk, String codecClass) {
        try {
            if (apk == null || codecClass == null) return;
            java.util.Properties p = new java.util.Properties();
            p.setProperty("fingerprint", fingerprint(apk));
            p.setProperty("codecClass", codecClass);
            File f = cacheFile();
            try (java.io.FileOutputStream out = new java.io.FileOutputStream(f)) {
                p.store(out, null);
            }
            // 目标进程未必有权限写 /data/local/tmp；失败静默忽略，不影响功能
            f.setReadable(true, false);
        } catch (Throwable ignored) {
        }
    }
}
