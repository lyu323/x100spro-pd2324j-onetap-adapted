package com.x100spro.onetap;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.lang.reflect.Method;

/** 通过 Shizuku 把命令放到 uid 2000 / u:r:shell:s0 域执行。 */
class Shell {
    static final String TAG = "[shizuku]";

    static String state() {
        try {
            Class<?> c = Class.forName("rikka.shizuku.Shizuku");
            Method ping = c.getMethod("pingBinder");
            Object alive = ping.invoke(null);
            Method ver = c.getMethod("getVersion");
            return "binder=" + alive + " version=" + ver.invoke(null);
        } catch (Throwable t) {
            return "Shizuku API 不可用：" + t;
        }
    }

    /** 打开一个 shell 域进程，调用方通过 getOutputStream() 向 stdin 写二进制。 */
    static Process open(String cmd) {
        try {
            Class<?> c = Class.forName("rikka.shizuku.Shizuku");
            Method np = null;
            for (Method m : c.getDeclaredMethods()) {
                if (m.getName().equals("newProcess")) { np = m; break; }
            }
            if (np == null) return null;
            Object[] args = new Object[np.getParameterTypes().length];
            args[0] = new String[]{"sh", "-c", cmd};
            for (int i = 1; i < args.length; i++) args[i] = null;
            Object o = np.invoke(null, args);
            return o instanceof Process ? (Process) o : null;
        } catch (Throwable e) { return null; }
    }

    /** 返回 [exit, stdout+stderr 合并文本]；命令在 shell 域执行。 */
    static String[] exec(String cmd, int timeoutSec) {
        Process p = null;
        try {
            Class<?> c = Class.forName("rikka.shizuku.Shizuku");
            Method np = null;
            for (Method m : c.getDeclaredMethods()) {
                if (m.getName().equals("newProcess")) { np = m; break; }
            }
            if (np == null) return new String[]{"-1", TAG + " newProcess 不存在"};
            Object[] args = new Object[np.getParameterTypes().length];
            args[0] = new String[]{"sh", "-c", cmd};
            for (int i = 1; i < args.length; i++) args[i] = null;
            Object o = np.invoke(null, args);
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
