package com.dsh.r143204;

import android.app.Activity;
import android.content.pm.PackageManager;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;

import rikka.shizuku.Shizuku;

/**
 * 143204 —— CVE-2026-143204 一键 root（Shizuku / shell 域，uid 2000）。
 *
 * assets: uar (b7778405…), uar_profile.json (verified=1), ksyms_raw.txt
 * 流程: Shizuku 授权 → 部署到 /data/local/tmp/r143204 →
 *       ./uar --profile uar_profile.json --late-load --cmd 'id; grep "^kernelsu " /proc/modules'
 */
public class MainActivity extends Activity {

    private static final String DIR = "/data/local/tmp/r143204";
    private static final int REQ = 4201;
    private static final String[] ASSETS = { "uar", "uar_profile.json", "ksyms_raw.txt" };

    private final Handler ui = new Handler(Looper.getMainLooper());

    private TextView statusShizuku, statusKsu, statusSu, statusMsg, logView, subTitle;
    private Button rootBtn;

    private boolean running = false;
    private boolean loaded = false;
    private boolean suOk = false;
    private long t0 = 0;
    private String lastElapsed = "";

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        buildUi();
        Shizuku.addRequestPermissionResultListener(
                new Shizuku.OnRequestPermissionResultListener() {
                    public void onRequestPermissionResult(int requestCode, int grantResult) {
                        ui.post(new Runnable() { public void run() { refresh(); } });
                    }
                });
        refresh();
    }

    @Override
    protected void onResume() {
        super.onResume();
        refresh();
    }

    /* ---------------- UI ---------------- */

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(20), dp(26), dp(20), dp(20));
        root.setBackgroundColor(0xFFF5F5F5);

        TextView h = new TextView(this);
        h.setText("143204");
        h.setTextSize(TypedValue.COMPLEX_UNIT_SP, 34);
        h.setTextColor(0xFF111111);
        h.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        root.addView(h);

        subTitle = new TextView(this);
        subTitle.setText("CVE-2026-143204 · shell 域 · FinaSU late-load");
        subTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        subTitle.setTextColor(0xFF666666);
        subTitle.setPadding(0, dp(4), 0, dp(10));
        root.addView(subTitle);

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(10), dp(16), dp(10));
        card.setBackgroundDrawable(roundRect(0xFFFFFFFF, 14, 0xFFDADADA));
        statusShizuku = addRow(card, "Shizuku", "检测中…");
        statusKsu = addRow(card, "内核模块", "—");
        statusSu = addRow(card, "su", "—");
        root.addView(card);

        statusMsg = new TextView(this);
        statusMsg.setText("等待操作");
        statusMsg.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        statusMsg.setTextColor(0xFF333333);
        statusMsg.setPadding(dp(2), dp(10), dp(2), dp(8));
        root.addView(statusMsg);

        rootBtn = new Button(this);
        rootBtn.setText("一键 root");
        rootBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        rootBtn.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { onButton(); }
        });
        root.addView(rootBtn);

        TextView note = new TextView(this);
        note.setText("需要 Shizuku 常驻（shell 域 uid 2000）。\n"
                + "成功后本 boot 内有效，重启失效。\n"
                + "运行中保持设备空闲，不要锁屏；异常情况下设备可能重启。");
        note.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        note.setTextColor(0xFF888888);
        note.setPadding(0, dp(8), 0, dp(10));
        root.addView(note);

        ScrollView lsv = new ScrollView(this);
        lsv.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));
        lsv.setBackgroundDrawable(roundRect(0xFF1E1E1E, 10, 0));
        lsv.setPadding(dp(4), dp(4), dp(4), dp(4));

        logView = new TextView(this);
        logView.setText("等待操作");
        logView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        logView.setTypeface(android.graphics.Typeface.MONOSPACE);
        logView.setPadding(dp(8), dp(8), dp(8), dp(8));
        logView.setTextColor(0xFFDDDDDD);
        logView.setTextIsSelectable(true);
        lsv.addView(logView);

        Button copyBtn = new Button(this);
        copyBtn.setText("复制日志");
        copyBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        copyBtn.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { copyLog(); }
        });
        root.addView(copyBtn);

        root.addView(lsv);
        setContentView(root);
    }

    private TextView addRow(LinearLayout parent, String label, String val) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, dp(5), 0, dp(5));
        TextView k = new TextView(this);
        k.setText(label);
        k.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        k.setTextColor(0xFF333333);
        row.addView(k, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        TextView v = new TextView(this);
        v.setText(val);
        v.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        v.setTextColor(0xFF888888);
        v.setGravity(Gravity.END);
        row.addView(v);
        parent.addView(row);
        return v;
    }

    private GradientDrawable roundRect(int color, int rad, int stroke) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(color);
        g.setCornerRadius(dp(rad));
        if (stroke != 0) g.setStroke(dp(1), stroke);
        return g;
    }

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density + 0.5f);
    }

    /* ---------------- 状态 ---------------- */

    private boolean shizukuOk() {
        try {
            return Shizuku.pingBinder()
                    && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable t) {
            return false;
        }
    }

    private void refresh() {
        if (shizukuOk()) {
            statusShizuku.setText("已授权");
            statusShizuku.setTextColor(0xFF2E7D32);
            exec("uname -r; grep -c '^kernelsu ' /proc/modules 2>/dev/null || echo 0; "
                    + "su -c id 2>&1 | head -1", new Callback() {
                public void onDone(String out) { parseState(out); updateButton(); }
            });
        } else {
            statusShizuku.setText(Shizuku.pingBinder() ? "未授权" : "未运行");
            statusShizuku.setTextColor(0xFFB23A3A);
            statusKsu.setText("—");
            statusSu.setText("—");
            updateButton();
        }
    }

    private void parseState(String out) {
        String[] lines = out.split("\n");
        if (lines.length > 0) subTitle.setText("CVE-2026-143204 · " + lines[0].trim());
        int n = 0;
        try { n = Integer.parseInt(lines.length > 1 ? lines[1].trim() : "0"); } catch (Throwable ignored) { }
        loaded = n > 0;
        statusKsu.setText(loaded ? "已加载" : "未加载");
        statusKsu.setTextColor(loaded ? 0xFF2E7D32 : 0xFF888888);
        suOk = out.contains("uid=0");
        statusSu.setText(suOk ? "可用 (uid=0)" : "不可用");
        statusSu.setTextColor(suOk ? 0xFF2E7D32 : 0xFF888888);
        if (!running) statusMsg.setText(loaded && suOk ? "已 root（本 boot 有效）" : "等待操作");
    }

    private void updateButton() {
        if (running) {
            rootBtn.setEnabled(false);
            rootBtn.setText("提权中…");
        } else if (!shizukuOk()) {
            rootBtn.setEnabled(true);
            rootBtn.setText("先授权 Shizuku");
        } else if (loaded && suOk) {
            rootBtn.setEnabled(false);
            rootBtn.setText("已 root");
        } else {
            rootBtn.setEnabled(true);
            rootBtn.setText("一键 root");
        }
    }

    private void onButton() {
        if (running) return;
        if (!shizukuOk()) {
            if (!Shizuku.pingBinder()) { toast("Shizuku 没在运行，先去启动 Shizuku"); return; }
            try { Shizuku.requestPermission(REQ); } catch (Throwable t) { toast("请求权限失败：" + t); }
            return;
        }
        startRoot();
    }

    /* ---------------- 主流程 ---------------- */

    private void startRoot() {
        running = true;
        rootBtn.setEnabled(false);
        rootBtn.setText("提权中…");
        statusMsg.setText("部署中…");
        logView.setText("");
        t0 = System.currentTimeMillis();
        deploy(new Callback() {
            public void onDone(String dep) {
                appendLog(dep);
                statusMsg.setText("提权中…（约 5–30 秒，别锁屏）");
                exec("cd " + DIR + " && ./uar --profile uar_profile.json --late-load "
                        + "--cmd 'id; grep \"^kernelsu \" /proc/modules' 2>&1", new Callback() {
                    public void onDone(String out) {
                        running = false;
                        lastElapsed = String.format("%.2f", (System.currentTimeMillis() - t0) / 1000.0);
                        appendLog(out);
                        appendLog("\n===== 总耗时 " + lastElapsed + " s =====\n");
                        saveLog(out + "\nTOTAL=" + lastElapsed + "s\n");
                        if (out.contains("LATE_LOAD_END live=1")) {
                            loaded = true;
                            statusMsg.setText("成功：KernelSU Live（耗时 " + lastElapsed + "s）");
                            toast("143204 提权成功");
                        } else if (out.trim().isEmpty()) {
                            statusMsg.setText("没有输出");
                        } else {
                            statusMsg.setText("失败（耗时 " + lastElapsed + "s，看日志）");
                        }
                        updateButton();
                    }
                });
            }
        });
    }

    private void deploy(final Callback cb) {
        final StringBuilder sb = new StringBuilder();
        try {
            File kit = new File(getExternalFilesDir(null), "kit");
            if (!kit.exists()) kit.mkdirs();
            for (String n : ASSETS) copyAsset(kit, n);
            sb.append("kit 就绪（").append(ASSETS.length).append(" 个文件）\n");
        } catch (Throwable t) {
            sb.append("部署失败：").append(t).append("\n");
        }
        final String res = sb.toString();
        exec("mkdir -p " + DIR + " && cp -f "
                + new File(getExternalFilesDir(null), "kit").getAbsolutePath()
                + "/* " + DIR + "/ && chmod 755 " + DIR + "/uar && sync; "
                + "echo DEPLOY_OK", new Callback() {
            public void onDone(String out) {
                cb.onDone(res + (out.contains("DEPLOY_OK") ? "已同步到 " + DIR + "\n" : out));
            }
        });
    }

    private void copyAsset(File kit, String name) throws Exception {
        InputStream in = getAssets().open(name);
        File f = new File(kit, name);
        FileOutputStream o = new FileOutputStream(f);
        byte[] buf = new byte[65536];
        int n;
        while ((n = in.read(buf)) > 0) o.write(buf, 0, n);
        o.close();
        in.close();
    }

    /* ---------------- Shizuku shell ---------------- */

    interface Callback { void onDone(String out); }

    private void exec(final String cmd, final Callback cb) {
        new Thread(new Runnable() {
            public void run() {
                StringBuilder sb = new StringBuilder();
                try {
                    moe.shizuku.server.IShizukuService svc =
                            moe.shizuku.server.IShizukuService.Stub.asInterface(
                                    new rikka.shizuku.ShizukuBinderWrapper(Shizuku.getBinder()));
                    final moe.shizuku.server.IRemoteProcess p =
                            svc.newProcess(new String[]{"/system/bin/sh", "-c", cmd}, null, null);
                    if (p == null) {
                        sb.append("[Shizuku 返回空进程]\n");
                    } else {
                        android.os.ParcelFileDescriptor pfd = p.getInputStream();
                        java.io.BufferedReader br = new java.io.BufferedReader(
                                new java.io.InputStreamReader(
                                        new android.os.ParcelFileDescriptor.AutoCloseInputStream(pfd)));
                        String line;
                        while ((line = br.readLine()) != null) sb.append(line).append('\n');
                        try { p.waitFor(); } catch (Throwable ignored) { }
                    }
                } catch (Throwable t) {
                    sb.append("[执行失败] ").append(t).append('\n');
                }
                final String out = sb.toString();
                ui.post(new Runnable() {
                    public void run() { cb.onDone(out); }
                });
            }
        }).start();
    }

    /* ---------------- 杂项 ---------------- */

    private void appendLog(String s) {
        String cur = logView.getText().toString();
        if (cur.startsWith("等待操作")) cur = "";
        String t = cur + s;
        if (t.length() > 20000) t = t.substring(t.length() - 20000);
        logView.setText(t);
    }

    private File logFile() {
        return new File(getExternalFilesDir(null), "last-run.txt");
    }

    private void saveLog(String s) {
        try {
            FileOutputStream o = new FileOutputStream(logFile(), false);
            o.write(s.getBytes("UTF-8"));
            o.close();
        } catch (Throwable ignored) { }
    }

    private void copyLog() {
        try {
            android.content.ClipboardManager cm =
                    (android.content.ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            cm.setPrimaryClip(android.content.ClipData.newPlainText(
                    "143204 log", logView.getText().toString()));
            toast("日志已复制");
        } catch (Throwable t) {
            toast("复制失败：" + t);
        }
    }

    private void toast(String s) {
        Toast.makeText(this, s, Toast.LENGTH_SHORT).show();
    }
}
