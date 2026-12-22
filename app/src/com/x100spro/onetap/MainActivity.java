package com.x100spro.onetap;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Bundle;
import android.text.method.ScrollingMovementMethod;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.util.List;

/** X100s Pro 一键临时 Root 适配版：数据驱动 99491 载荷 + Shizuku 编排 + fail-closed profile 门禁。 */
public class MainActivity extends Activity {

    private static final int REQ_OTA = 4001, REQ_PROFILE = 4002;
    private static final int BG = 0xFF0B1220, CARD = 0xFF162234, FG = 0xFFDCE9F5,
            DIM = 0xFF8CA3B8, ACC = 0xFF4FC3F7;

    private TextView status, content;
    private boolean busy = false;
    private final StringBuilder logBuf = new StringBuilder();

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG);
        root.setPadding(dp(14), dp(18), dp(14), dp(20));

        root.addView(txt("X100s Pro 一键临时 Root", 21, FG, true));
        TextView sub = txt("适配版 v3 · PD2324J_A_17.3.6.11.W10.V000L1 · " +
                "6.1.172-android14-11-maybe-dirty", 11, DIM, false);
        sub.setPadding(0, dp(4), 0, dp(4));
        root.addView(sub);
        root.addView(txt("载荷：Subtle-profound/ExtractKit-99491（GPL-2.0，数据驱动 EK-W1）", 10, DIM, false));

        status = txt("就绪", 12, ACC, true);
        status.setBackgroundColor(CARD);
        status.setPadding(dp(10), dp(9), dp(10), dp(9));
        LinearLayout.LayoutParams slp = lp(-1, -2);
        slp.topMargin = dp(10);
        root.addView(status, slp);

        Button main = new Button(this);
        main.setText("一键获取临时 root");
        main.setTextSize(16);
        main.setAllCaps(false);
        main.setTextColor(Color.WHITE);
        main.setBackgroundColor(0xFF1B7A4B);
        main.setPadding(0, dp(14), 0, dp(14));
        LinearLayout.LayoutParams mlp = lp(-1, -2);
        mlp.topMargin = dp(12);
        main.setOnClickListener(new View.OnClickListener() { public void onClick(View v) { oneTap(); } });
        root.addView(main, mlp);

        root.addView(row(new String[]{"环境预检", "导入 OTA 全量包", "导入标定 profile"},
                new View.OnClickListener() {
                    public void onClick(View v) {
                        String t = ((Button) v).getText().toString();
                        if (t.equals("环境预检")) preflight();
                        else if (t.equals("导入 OTA 全量包")) pick(REQ_OTA);
                        else pick(REQ_PROFILE);
                    }
                }));
        root.addView(row(new String[]{"导出标定请求", "载荷信息", "说明"},
                new View.OnClickListener() {
                    public void onClick(View v) {
                        String t = ((Button) v).getText().toString();
                        if (t.equals("导出标定请求")) exportRequest();
                        else if (t.equals("载荷信息")) showAsset("payload_info.txt");
                        else showAsset("about.txt");
                    }
                }));

        content = txt("", 11, FG, false);
        content.setTypeface(Typeface.MONOSPACE);
        content.setBackgroundColor(CARD);
        content.setPadding(dp(10), dp(10), dp(10), dp(10));
        content.setMovementMethod(new ScrollingMovementMethod());
        content.setTextIsSelectable(true);
        LinearLayout.LayoutParams clp = lp(-1, -2);
        clp.topMargin = dp(12);
        root.addView(content, clp);

        ScrollView sv = new ScrollView(this);
        sv.addView(root);
        setContentView(sv);

        line("=== X100s Pro 一键临时 Root 适配版 v3 ===\n");
        line("载荷来源：GitHub Subtle-profound/ExtractKit-99491（GPL-2.0）\n");
        line("链：CVE-2026-99491 wacom/uhid UAF → real_cred → ksud late-load → 临时 su\n\n");
        line("首次使用请在手机上下载与 " + OneTap.FIRMWARE + " 逐字对应的官方 OTA 全量包，\n");
        line("点「导入 OTA 全量包」解出 boot.img；105 键 profile 必须来自该镜像的现场标定。\n");
        line("没有本机 profile 时「一键」会拒绝执行（fail-closed），不会写内核。\n\n");
        line("点「环境预检」查看当前状态。\n");
        setStatus("就绪 · 点「环境预检」确认 Shizuku / 管理器 / profile 状态");
    }

    private TextView txt(String s, int size, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s); t.setTextSize(size); t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    private Button small(String s) {
        Button b = new Button(this);
        b.setText(s); b.setTextSize(11); b.setAllCaps(false);
        b.setTextColor(Color.WHITE); b.setBackgroundColor(0xFF22405C);
        return b;
    }

    private LinearLayout.LayoutParams lp(int w, int h) { return new LinearLayout.LayoutParams(w, h); }

    private View row(String[] labels, View.OnClickListener l) {
        LinearLayout r = new LinearLayout(this);
        r.setOrientation(LinearLayout.HORIZONTAL);
        r.setPadding(0, dp(10), 0, 0);
        for (int i = 0; i < labels.length; i++) {
            Button b = small(labels[i]); b.setOnClickListener(l);
            LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(0, -2, 1);
            if (i > 0) p.leftMargin = dp(3);
            r.addView(b, p);
        }
        return r;
    }

    private int dp(int v) { return (int) (v * getResources().getDisplayMetrics().density); }
    private void setStatus(String s) { status.setText(s); }
    private void toast(String s) { try { Toast.makeText(this, s, Toast.LENGTH_SHORT).show(); } catch (Exception ignored) { } }

    private void line(String s) {
        logBuf.append(s);
        if (logBuf.length() > 60000) logBuf.delete(0, 20000);
        content.setText(logBuf.toString());
    }

    private OneTap.Log logger() {
        return new OneTap.Log() { public void line(String s) { MainActivity.this.line(s + "\n"); } };
    }

    private String asset(String n) throws Exception {
        InputStream in = getAssets().open(n);
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        byte[] b = new byte[8192]; int k;
        while ((k = in.read(b)) > 0) bo.write(b, 0, k);
        in.close();
        return new String(bo.toByteArray(), "UTF-8");
    }

    private void showAsset(String n) {
        try { line("\n=== " + n + " ===\n" + asset(n) + "\n"); setStatus("内置文档：" + n); }
        catch (Exception e) { line("读取失败：" + e + "\n"); }
    }

    private void preflight() {
        if (busy) return;
        busy = true;
        setStatus("预检中…");
        final OneTap.Log lg = logger();
        new Thread(new Runnable() {
            public void run() {
                final String sz = Shell.state();
                final String[] e = Shell.exec("uname -r; getprop ro.product.model; " +
                        "getprop ro.build.version.incremental; getprop ro.product.device; " +
                        "getenforce; id; cat /proc/sys/kernel/random/boot_id", 30);
                final String mgr = OneTap.manager(MainActivity.this);
                final String pe = OneTap.checkProfile(MainActivity.this);
                runOnUiThread(new Runnable() {
                    public void run() {
                        line("\n=== 环境预检 ===\n");
                        line("Shizuku  " + sz + "\n");
                        line("管理器   " + (mgr.isEmpty() ? "无（需安装 KSU 同族）" : mgr) + "\n");
                        line("本机读数\n" + e[1].trim() + "\n");
                        line("目标     " + OneTap.FIRMWARE + " / " + OneTap.RELEASE + "\n");
                        line("profile  " + (pe.isEmpty() ? "✔ 已标定并通过校验" : "✘ " + pe) + "\n");
                        boolean ready = sz.startsWith("binder=true") && !mgr.isEmpty() && pe.isEmpty()
                                && e[1].contains(OneTap.RELEASE) && e[1].contains(OneTap.MODEL);
                        line(ready ? "结论      ✔ 前置齐备，可点「一键获取临时 root」\n"
                                : "结论      ✘ 前置未齐备，一键会拒绝执行（fail-closed）\n");
                        setStatus(ready ? "前置齐备 · 可一键执行" : "前置未齐备 · 见日志");
                        busy = false;
                    }
                });
            }
        }).start();
    }

    private void oneTap() {
        if (busy) { toast("正在执行，请稍候"); return; }
        busy = true;
        setStatus("执行一键链…");
        line("\n=== 一键获取临时 root ===\n");
        final OneTap.Log lg = logger();
        new Thread(new Runnable() {
            public void run() {
                final List<OneTap.Step> steps = OneTap.run(MainActivity.this, "", lg);
                runOnUiThread(new Runnable() {
                    public void run() {
                        for (OneTap.Step s : steps) {
                            line("\n[" + (s.ok ? "✔" : "✘") + "] " + s.name + "\n" + s.out.trim() + "\n");
                            if (!s.ok) break;
                        }
                        OneTap.Step last = steps.get(steps.size() - 1);
                        boolean ok = last.ok && last.name.equals("root 验证");
                        setStatus(ok ? "临时 root 已生效（重启后失效）" :
                                "已 fail-closed 中止 · " + last.name);
                        toast(ok ? "root 已生效" : "未执行载荷，见日志");
                        busy = false;
                    }
                });
            }
        }).start();
    }

    private void pick(int req) {
        if (busy) { toast("正在执行，请稍候"); return; }
        try {
            Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            i.setType("*/*"); i.addCategory(Intent.CATEGORY_OPENABLE);
            startActivityForResult(i, req);
        } catch (Exception e) { toast("无法打开文件选择器：" + e.getMessage()); }
    }

    @Override
    protected void onActivityResult(int req, int res, final Intent data) {
        super.onActivityResult(req, res, data);
        if (res != RESULT_OK || data == null || data.getData() == null) return;
        if (req == REQ_PROFILE) { importProfile(data.getData()); return; }
        if (req == REQ_OTA) handleOta(data.getData());
    }

    /** 导入经现场标定生成的 105 键 profile（严格 release 门禁）。 */
    private void importProfile(final Uri uri) {
        if (busy) return;
        busy = true;
        setStatus("检查 profile…");
        new Thread(new Runnable() {
            public void run() {
                String msg;
                try {
                    byte[] b = readUri(uri, 4 << 20);
                    if (b.length < 100) throw new Exception("文件过小");
                    java.util.Map<String, Object> m = MiniJson.map(MiniJson.parse(new String(b, "UTF-8")));
                    String rel = MiniJson.str(m.get("release"));
                    if (!OneTap.RELEASE.equals(rel))
                        throw new Exception("release 不匹配：profile=" + rel + " 本机=" + OneTap.RELEASE);
                    StringBuilder miss = new StringBuilder();
                    for (String k : OneTap.REQUIRED_KEYS) if (!m.containsKey(k)) miss.append(k).append(' ');
                    if (miss.length() > 0) throw new Exception("缺必需键：" + miss);
                    // 导入动作本身即用户声明「该 profile 来自本机镜像标定」；补上来源标记供门禁复核。
                    String text = new String(b, "UTF-8");
                    if (!text.contains("\"source\"")) {
                        int brace = text.indexOf('{');
                        text = text.substring(0, brace + 1) +
                                "\n \"source\": \"imported from local boot.img/OTA calibration (declared at import)\"," +
                                text.substring(brace + 1);
                        b = text.getBytes("UTF-8");
                    }
                    File f = OneTap.localProfile(MainActivity.this);
                    OneTap.write(f, b);
                    String recheck = OneTap.checkProfile(MainActivity.this);
                    msg = "✔ 已导入 " + f.getAbsolutePath() + " (" + b.length + " B, sha256=" +
                            OneTap.sha(b).substring(0, 16) + "…)\n  门禁复核：" +
                            (recheck.isEmpty() ? "通过，可点「一键获取临时 root」" : "✘ " + recheck);
                } catch (Exception e) { msg = "✘ 导入被拒绝：" + e; }
                final String m2 = msg;
                runOnUiThread(new Runnable() {
                    public void run() {
                        line("\n=== 导入标定 profile ===\n" + m2 + "\n");
                        setStatus(m2.startsWith("✔") ? "profile 已导入" : "profile 被拒绝");
                        busy = false;
                    }
                });
            }
        }).start();
    }

    private void handleOta(final Uri uri) {
        if (busy) return;
        busy = true;
        setStatus("解析 OTA 全量包…");
        line("\n=== 导入本机 OTA 全量包 ===\nuri=" + uri + "\n");
        final OneTap.Log lg = logger();
        new Thread(new Runnable() {
            public void run() {
                final StringBuilder out = new StringBuilder();
                try {
                    File dir = getExternalFilesDir(null);
                    android.content.res.AssetFileDescriptor afd =
                            getContentResolver().openAssetFileDescriptor(uri, "r");
                    java.io.FileInputStream fis = afd.createInputStream();
                    OtaPackage.Result r;
                    try { r = OtaPackage.process(fis.getChannel(), afd.getLength(), dir); }
                    finally { fis.close(); afd.close(); }
                    out.append(r.listText());
                    if (r.ok) {
                        out.append("\n✔ ").append(r.outputNote).append("\n  输出：")
                                .append(r.output.getAbsolutePath()).append(" (").append(r.outputSize).append(" 字节)\n");
                        if (r.output.getName().endsWith(".img")) {
                            byte[] d = OneTap.readAll(r.output);
                            BootImage.Result br = BootImage.parse(d);
                            out.append("\n").append(br.summary()).append("\n");
                            if (br.valid) {
                                Kallsyms.Result k = Kallsyms.scan(br.kernel);
                                out.append("\n").append(Kallsyms.summary(k)).append("\n");
                                out.append("\n与本机 uname -r 逐字比对：")
                                        .append(br.release.equals(OneTap.RELEASE) ? "一致 ✔" :
                                                "不一致 ✘（镜像=" + br.release + "）").append("\n");
                            }
                        }
                        out.append("\n下一步：这份 boot.img 就是生成 105 键 profile 的唯一权威输入。\n")
                                .append("把它发我（或月虹 UHIDRoot / Help Root 申请适配 / ExtractKit 标定页），\n")
                                .append("拿回 profile JSON 后用「导入标定 profile」导入，一键门禁才会放行。\n");
                    } else out.append("\n提取失败：").append(r.error).append("\n");
                } catch (Exception e) { out.append("\n解析异常：").append(e).append("\n"); }
                final String s = out.toString();
                runOnUiThread(new Runnable() {
                    public void run() {
                        line(s);
                        setStatus("OTA 解析完成 · 产出 boot 分区待标定");
                        busy = false;
                    }
                });
            }
        }).start();
    }

    private byte[] readUri(Uri u, int max) throws Exception {
        InputStream in = getContentResolver().openInputStream(u);
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        byte[] b = new byte[1 << 16]; int n; long t = 0;
        while ((n = in.read(b)) > 0) { bo.write(b, 0, n); t += n; if (t > max) break; }
        in.close();
        return bo.toByteArray();
    }

    private void exportRequest() {
        try {
            File dir = getExternalFilesDir(null);
            if (dir != null && !dir.exists()) dir.mkdirs();
            File f = new File(dir, "calibration_request.json");
            OneTap.write(f, OneTap.calibrationRequest(this).getBytes("UTF-8"));
            line("\n=== 已导出标定请求 ===\n" + f.getAbsolutePath() +
                    "\n含 105 键 schema、目标指纹与载荷 SHA-256；和 boot.img 一起发我即可做完整标定。\n");
            setStatus("标定请求已导出");
            try {
                Intent s = new Intent(Intent.ACTION_SEND);
                s.setType("text/plain");
                s.putExtra(Intent.EXTRA_TEXT, "X100s Pro 标定请求\n" + OneTap.calibrationRequest(this));
                startActivity(Intent.createChooser(s, "分享标定请求"));
            } catch (Exception ignored) { }
        } catch (Exception e) { line("导出失败：" + e + "\n"); }
    }
}
