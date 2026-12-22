package com.x100spro.onetap;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.lang.reflect.Method;

/** 通过 Shizuku 把命令放到 uid 2000 / u:r:shell:s0 域执行。

 *  v3.1 修复：newProcess 是 private static，必须 setAccessible(true)；
 *  且 ShizukuRemoteProcess 继承 java.lang.Process，可直接当 Process 用。
 */
class Shell {
    static final String TAG = "[shizuku]";

    /** 定位 private static newProcess，兼容 (String[],String[],String) 与 (String[],String) 两种代际。 */
    private static Method findNewProcess() {
        try {
            Class<?> c = Class.forName("rikka.shizuku.Shizuku", false, Shell.class.getClassLoader());
            for (Method m : c.getDeclaredMethods()) {
                if (!m.getName().equals("newProcess")) continue;
                Class<?>[] p = m.getParameterTypes();
                if (p.length >= 2 && p[0] == String[].class) {
                    try { m.setAccessible(true); } catch (Exception ignored) { }
                    return m;
                }
            }
        } catch (Throwable ignored) { }
        return null;
    }

    private static Object[] arguments(Method m, String[] cmd) {
        Object[] a = new Object[m.getParameterTypes().length];
        a[0] = cmd;
        for (int i = 1; i < a.length; i++) a[i] = null;
        return a;
    }

    static String state() {
        try {
            Class<?> c = Class.forName("rikka.shizuku.Shizuku");
            Method ping = c.getMethod("pingBinder");
            Object alive = ping.invoke(null);
            StringBuilder b = new StringBuilder("binder=").append(alive);
            try {
                Method ver = c.getMethod("getVersion");
                b.append(" version=").append(ver.invoke(null));
                Method perm = c.getMethod("checkSelfPermission");
                b.append(" permission=").append(perm.invoke(null));
            } catch (Throwable ignored) { }
            return b.toString();
        } catch (Throwable t) {
            return "Shizuku API 不可用：" + t;
        }
    }

    /** 申请 Shizuku 权限（公开 API）；返回提示文本。 */
    static String requestPermission() {
        try {
            Class<?> c = Class.forName("rikka.shizuku.Shizuku");
            Method perm = c.getMethod("checkSelfPermission");
            Object v = perm.invoke(null);
            if (v instanceof Integer && ((Integer) v) == 0) return "已授权";
            Method req = c.getMethod("requestPermission", int.class);
            req.invoke(null, 0);
            return "已弹出授权请求（请在 Shizuku 弹窗中点允许）";
        } catch (Throwable t) {
            return "权限请求失败：" + t;
        }
    }

    /** 打开一个 shell 域进程，调用方通过 getOutputStream() 向 stdin 写二进制。 */
    static Process open(String cmd) {
        try {
            Method m = findNewProcess();
            if (m == null) return null;
            Object o = m.invoke(null, arguments(m, new String[]{"sh", "-c", cmd}));
            return o instanceof Process ? (Process) o : null;
        } catch (Throwable e) { return null; }
    }

    /** 返回 [exit, stdout+stderr 合并文本]；命令在 shell 域执行。 */
    static String[] exec(String cmd, int timeoutSec) {
        Process p = null;
        try {
            Method m = findNewProcess();
            if (m == null) return new String[]{"-1", TAG + " newProcess 不存在"};
            Object o = m.invoke(null, arguments(m, new String[]{"sh", "-c", cmd}));
            if (!(o instanceof Process)) return new String[]{"-1", TAG + " newProcess 返回非 Process: " + o};
            p = (Process) o;
            final Process fp = p;
            final StringBuilder sb = new StringBuilder();
            Thread t = new Thread(new Runnable() {
                public void run() {
                    try {
                        BufferedReader r = new BufferedReader(new InputStreamReader(fp.getInputStream()), 2048);
                        BufferedReader e = new BufferedReader(new InputStreamReader(fp.getErrorStream()), 2048);
                        String l;
                        while ((l = r.readLine()) != null) sb.append(l).append('\n');
                        while ((l = e.readLine()) != null) sb.append(l).append('\n');
                        r.close(); e.close();
                    } catch (Exception ignored) { }
                }
            });
            t.setDaemon(true);
            t.start();
            try {
                Method w = p.getClass().getMethod("waitForTimeout", long.class, java.util.concurrent.TimeUnit.class);
                w.invoke(p, (long) timeoutSec, java.util.concurrent.TimeUnit.SECONDS);
            } catch (Exception ignored) { }
            try { t.join(timeoutSec * 1000L); } catch (InterruptedException ignored) { }
            int rc;
            try { rc = p.exitValue(); } catch (Exception e) { p.destroy(); rc = -1; }
            try { p.getInputStream().close(); p.getErrorStream().close(); p.getOutputStream().close(); }
            catch (Exception ignored) { }
            return new String[]{String.valueOf(rc), sb.toString()};
        } catch (Throwable e) {
            if (p != null) p.destroy();
            return new String[]{"-1", TAG + " exec 失败：" + e};
        }
    }
}
