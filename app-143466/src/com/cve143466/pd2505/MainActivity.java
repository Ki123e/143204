package com.cve143466.pd2505;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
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
 * 143466 临时 root（PD2505 / 6.12.81 g84df9a）。
 *
 * 链路：143466 TCPv6 fake sk_buff 32 位写 -> selinux/cred/capable LSM/sysctl 重定向
 *       -> ptrace 端局 -> libhkd_probe 处理 hooks_defend -> FinaSU libksud late-load。
 *
 * App 把 assets 部署到 /data/local/tmp/r143466，通过 Shizuku(shell uid 2000)
 * 运行 run.sh，解析 RUN_OK/LATE_LOAD_END live=1 更新界面。
 */
public class MainActivity extends Activity {

    private static final String DIR = "/data/local/tmp/r143466";
    private static final int REQ = 4201;
    private static final String[] ASSETS = {
            "cve143466", "profile.json", "run.sh", "stage.sh",
            "ksyms_raw.txt.gz", "libhkd_probe.so",
            "libptrace_exec.so", "libptrace_inject.so"
    };

    private final Handler ui = new Handler(Looper.getMainLooper());

    private TextView statusShizuku, statusModule, statusSu, statusMgr, logView, subTitle;
    private final java.util.List<String[]> managers = new java.util.ArrayList<>();
    private String mgrPkg = "";

    private static final String[][] KNOWN_MGR = {
            {"me.yuki.fina", "FinaSU"},
    };
    private Button rootBtn;

    private boolean running = false;
    private boolean shizukuOk = false;
    private boolean loaded = false;
    private boolean suOk = false;
    private String kernel = "";
    private String model = "";

    /* ---------------- UI ---------------- */

    private int dp(int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v,
                getResources().getDisplayMetrics());
    }

    private TextView text(String s, int sp, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(color);
        if (bold) t.setTypeface(null, android.graphics.Typeface.BOLD);
        return t;
    }

    private LinearLayout card() {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.WHITE);
        bg.setCornerRadius(dp(14));
        c.setBackground(bg);
        c.setPadding(dp(16), dp(12), dp(16), dp(12));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(14);
        c.setLayoutParams(lp);
        return c;
    }

    private LinearLayout statusRow(String label) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, dp(4), 0, dp(4));
        TextView l = text(label, 14, 0xFF666666, false);
        l.setWidth(dp(96));
        TextView v = text("…", 14, 0xFF222222, false);
        row.addView(l);
        row.addView(v);
        row.setTag(v);
        return row;
    }

    private View buildPage() {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(0xFFF5F3FA);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(20), dp(28), dp(20), dp(28));
        scroll.addView(root);

        root.addView(text("143466临时root", 24, 0xFF1F1B2E, true));
        subTitle = text("PD2505 · 内核读取中…", 13, 0xFF7A7490, false);
        subTitle.setPadding(0, dp(4), 0, 0);
        root.addView(subTitle);

        String ver = "?";
        try {
            ver = getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
        } catch (Throwable ignored) { }
        TextView verView = text("v" + ver + " · 开源与致谢见底部", 11, 0xFF9A94AC, false);
        verView.setPadding(0, dp(2), 0, 0);
        root.addView(verView);

        LinearLayout c1 = card();
        LinearLayout r1 = statusRow("Shizuku");
        LinearLayout r2 = statusRow("内核模块");
        LinearLayout r3 = statusRow("su");
        statusShizuku = (TextView) r1.getTag();
        statusModule = (TextView) r2.getTag();
        statusSu = (TextView) r3.getTag();
        LinearLayout r4 = statusRow("管理器");
        statusMgr = (TextView) r4.getTag();
        r4.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { showManagerPicker(); }
        });
        c1.addView(r1);
        c1.addView(r2);
        c1.addView(r3);
        c1.addView(r4);
        root.addView(c1);

        rootBtn = new Button(this);
        rootBtn.setText("一键提权");
        rootBtn.setAllCaps(false);
        rootBtn.setTextSize(17);
        rootBtn.setTextColor(Color.WHITE);
        GradientDrawable bb = new GradientDrawable();
        bb.setColor(0xFF6C4FD8);
        bb.setCornerRadius(dp(26));
        rootBtn.setBackground(bb);
        LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(52));
        blp.topMargin = dp(20);
        rootBtn.setLayoutParams(blp);
        rootBtn.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { onMainClick(); }
        });
        root.addView(rootBtn);

        TextView note = text("临时 root：重启后消失，每次开机只能尝试一次。\n"
                + "需要 Shizuku 常驻 + FinaSU；完整链可能耗时数分钟，不要锁屏。\n"
                + "失败或成功后不要杀后台进程；重试请完整重启手机。", 12, 0xFF8A849C, false);
        note.setPadding(dp(4), dp(10), dp(4), 0);
        root.addView(note);

        TextView credits = text("开源与致谢 · 查看用到的开源项目 →", 13, 0xFF6C4FD8, true);
        credits.setPadding(dp(4), dp(14), dp(4), 0);
        credits.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                startActivity(new Intent(MainActivity.this, CreditsActivity.class));
            }
        });
        root.addView(credits);

        root.addView(text("运行日志", 13, 0xFF7A7490, true));
        ScrollView logScroll = new ScrollView(this);
        logScroll.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(420)));
        logScroll.setBackgroundColor(0xFFF2F0F7);
        logScroll.setPadding(dp(6), dp(6), dp(6), dp(6));
        logView = text("等待操作…", 12, 0xFF2B2B2B, false);
        logView.setTextIsSelectable(true);
        logView.setTypeface(android.graphics.Typeface.MONOSPACE);
        logView.setPadding(dp(4), dp(6), dp(4), 0);
        logScroll.addView(logView);
        root.addView(logScroll);

        Button copyBtn = new Button(this);
        copyBtn.setText("复制日志");
        copyBtn.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { copyLog(); }
        });
        root.addView(copyBtn);

        return scroll;
    }

    /* ---------------- 生命周期 ---------------- */

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setContentView(buildPage());
        Shizuku.addRequestPermissionResultListener(
                new Shizuku.OnRequestPermissionResultListener() {
                    public void onRequestPermissionResult(int requestCode, int grantResult) {
                        refresh();
                    }
                });
        loadPrevLog();
        mgrPkg = getSharedPreferences("r143466", MODE_PRIVATE).getString("mgr", "");
        ui.postDelayed(new Runnable() { public void run() { detectManagers(); } }, 500);
        ui.postDelayed(new Runnable() { public void run() { refresh(); } }, 300);
        ui.postDelayed(new Runnable() { public void run() { refresh(); } }, 1500);
    }

    @Override
    protected void onResume() {
        super.onResume();
        ui.postDelayed(new Runnable() { public void run() { detectManagers(); } }, 200);
        ui.postDelayed(new Runnable() { public void run() { refresh(); } }, 400);
    }

    /* ---------------- 状态 ---------------- */

    private boolean shizukuReady() {
        try {
            return Shizuku.pingBinder()
                    && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable t) {
            return false;
        }
    }

    private void requestPermission() {
        try {
            if (!Shizuku.pingBinder()) { toast("Shizuku 没在运行，先去启动 Shizuku"); return; }
            Shizuku.requestPermission(REQ);
        } catch (Throwable t) {
            toast("请求 Shizuku 权限失败：" + t);
        }
    }

    private String mgrLabel(String pkg) {
        for (String[] k : KNOWN_MGR) if (k[0].equals(pkg)) return k[1];
        return pkg;
    }

    private String mgrVersion(String pkg) {
        for (String[] m : managers) if (m[0].equals(pkg)) return m.length > 1 ? m[1] : "";
        return "";
    }

    private void updateMgrRow() {
        if (statusMgr == null) return;
        if (mgrPkg.isEmpty()) {
            statusMgr.setText("未检测到");
            statusMgr.setTextColor(0xFFB23A3A);
            return;
        }
        String v = mgrVersion(mgrPkg);
        statusMgr.setText(mgrLabel(mgrPkg) + (v.isEmpty() ? "" : " " + v) + "  ▾");
        statusMgr.setTextColor(0xFF2E7D32);
    }

    /** 列出本机可用的 KSU 系管理器（包名|版本），不写死包名。 */
    private void detectManagers() {
        String cmd = "if pm path me.yuki.fina >/dev/null 2>&1; then "
                + "v=$(dumpsys package me.yuki.fina 2>/dev/null | "
                + "sed -n 's/.*versionName=//p' | head -1); "
                + "echo \"me.yuki.fina|$v\"; fi";
        exec(cmd, new Callback() {
            public void onDone(String out) {
                managers.clear();
                for (String l : out.split("\n")) {
                    String t = l.trim();
                    if (t.isEmpty() || !t.contains("|")) continue;
                    String[] kv = t.split("\\|", 2);
                    managers.add(new String[]{kv[0], kv.length > 1 ? kv[1] : ""});
                }
                java.util.Collections.sort(managers, new java.util.Comparator<String[]>() {
                    public int compare(String[] a, String[] b) {
                        return mgrRank(a[0]) - mgrRank(b[0]);
                    }
                });
                if (mgrPkg.isEmpty() || !containsMgr(mgrPkg)) {
                    String saved = getSharedPreferences("r143466", MODE_PRIVATE)
                            .getString("mgr", "");
                    if (!saved.isEmpty() && containsMgr(saved)) mgrPkg = saved;
                    else if (!managers.isEmpty()) mgrPkg = managers.get(0)[0];
                }
                updateMgrRow();
            }
        });
    }

    private int mgrRank(String pkg) {
        for (int i = 0; i < KNOWN_MGR.length; i++) if (KNOWN_MGR[i][0].equals(pkg)) return i;
        return 100;
    }

    private boolean containsMgr(String pkg) {
        for (String[] m : managers) if (m[0].equals(pkg)) return true;
        return false;
    }

    private void showManagerPicker() {
        if (managers.isEmpty()) {
            toast("没检测到已安装的 KSU 系管理器");
            detectManagers();
            return;
        }
        final String[] labels = new String[managers.size()];
        int checked = 0;
        for (int i = 0; i < managers.size(); i++) {
            String[] m = managers.get(i);
            labels[i] = mgrLabel(m[0]) + (m[1].isEmpty() ? "" : "  " + m[1])
                    + "\n" + m[0];
            if (m[0].equals(mgrPkg)) checked = i;
        }
        new android.app.AlertDialog.Builder(this)
                .setTitle("选择管理器")
                .setSingleChoiceItems(labels, checked,
                        new android.content.DialogInterface.OnClickListener() {
                            public void onClick(android.content.DialogInterface d, int which) {
                                mgrPkg = managers.get(which)[0];
                                getSharedPreferences("r143466", MODE_PRIVATE).edit()
                                        .putString("mgr", mgrPkg).apply();
                                updateMgrRow();
                                d.dismiss();
                                toast("已选择 " + mgrLabel(mgrPkg));
                            }
                        })
                .setNegativeButton("取消", null)
                .show();
    }

    private void refresh() {
        shizukuOk = shizukuReady();
        if (!shizukuOk) {
            statusShizuku.setText("未就绪");
            statusShizuku.setTextColor(0xFFB23A3A);
            updateButton();
            if (kernel.isEmpty()) {
                try { kernel = System.getProperty("os.version", ""); } catch (Throwable ignored) { }
                subTitle.setText("PD2505 · " + kernel);
            }
            return;
        }
        statusShizuku.setText("已授权");
        statusShizuku.setTextColor(0xFF2E7D32);
        exec("echo K=$(uname -r); echo M=$(getprop ro.product.model); "
                + "echo L=$(grep -c '^kernelsu ' /proc/modules 2>/dev/null); "
                + "echo S=$(su -c id 2>/dev/null | grep -c uid=0)", new Callback() {
            public void onDone(String out) {
                kernel = val(out, "K=", kernel);
                model = val(out, "M=", model);
                String l = val(out, "L=", "0");
                String s = val(out, "S=", "0");
                loaded = "1".equals(l) || l.startsWith("1");
                suOk = "1".equals(s) || s.startsWith("1");
                subTitle.setText((model.isEmpty() ? "PD2505" : model) + " · " + kernel);
                statusModule.setText(loaded ? "已加载" : "未加载");
                statusModule.setTextColor(loaded ? 0xFF2E7D32 : 0xFFB23A3A);
                statusSu.setText(suOk ? "可用（uid=0）" : "不可用");
                statusSu.setTextColor(suOk ? 0xFF2E7D32 : 0xFFB23A3A);
                updateButton();
            }
        });
    }

    private void updateButton() {
        if (running) return;
        rootBtn.setEnabled(true);
        if (!shizukuOk) {
            rootBtn.setText("先授权 Shizuku");
        } else if (loaded && suOk) {
            rootBtn.setText("已提权 · 打开管理器");
        } else if (loaded) {
            rootBtn.setText("模块已加载 · 补 su");
        } else {
            rootBtn.setText("一键提权");
        }
    }

    /* ---------------- 主流程 ---------------- */

    private void onMainClick() {
        if (!shizukuOk) { requestPermission(); return; }
        if (running) return;
        if (loaded && suOk) { openManager(); return; }
        startRoot();
    }

    private void startRoot() {
        running = true;
        rootBtn.setEnabled(false);
        rootBtn.setText("提权中…");
        logView.setText("部署 kit …\n");
        deploy(new Callback() {
            public void onDone(String dep) {
                appendLog(dep);
                appendLog("开始执行（约 5–40 秒，别锁屏）…\n");
                execStream("cd " + DIR + " && sh run.sh 2>&1", new Callback() {
                    public void onDone(String out) {
                        running = false;
                        saveLog(out);
                        rootBtn.setEnabled(true);
                        if (out.contains("RUN_OK live=1") || out.contains("LATE_LOAD_END live=1")) {
                            loaded = true;
                            suOk = out.contains("uid=0");
                            statusModule.setText("已加载");
                            statusModule.setTextColor(0xFF2E7D32);
                            statusSu.setText(suOk ? "可用（uid=0）" : "不可用");
                            statusSu.setTextColor(suOk ? 0xFF2E7D32 : 0xFFB23A3A);
                            toast(suOk ? "143466 提权成功" : "模块已加载，su 待补");
                            updateButton();
                            if (suOk) {
                                appendLog("\n[提示] 1.5 秒后自动打开 " + mgrLabel(mgrPkg) + "…\n");
                                ui.postDelayed(new Runnable() {
                                    public void run() { openManager(); }
                                }, 1500);
                            }
                        } else if (out.trim().isEmpty()) {
                            toast("没有任何输出：脚本没跑起来（装的是最新版吗？）");
                            appendLog("\n[提示] 脚本没有产生任何输出，通常是安装包版本不对或 Shizuku 会话中断。\n");
                            refresh();
                        } else {
                            String err = val(out, "ERR=", "?");
                            if ("need_reboot".equals(err)) {
                                toast("当前已加载别的管理器的模块，重启后再切");
                                appendLog("\n[提示] 切换管理器需要重启：内核里已经加载了上一个管理器的模块。\n");
                            } else if ("early_boot".equals(err)) {
                                String wait = val(out, "WAIT=", "?");
                                toast("刚开机，再等约 " + wait + " 秒");
                            } else {
                                toast("失败：" + err);
                            }
                            refresh();
                        }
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
                + "/* " + DIR + "/ && chmod 755 " + DIR + "/cve143466 "
                + DIR + "/run.sh " + DIR + "/stage.sh "
                + DIR + "/libhkd_probe.so " + DIR + "/libptrace_exec.so "
                + DIR + "/libptrace_inject.so; "
                + "echo DEPLOY_OK", new Callback() {
            public void onDone(String out) {
                cb.onDone(res + (out.contains("DEPLOY_OK") ? "已同步到 " + DIR + "\n" : out));
            }
        });
    }

    private void copyAsset(File kit, String name) throws Exception {
        InputStream in = getAssets().open(name);
        FileOutputStream out = new FileOutputStream(new File(kit, name));
        byte[] buf = new byte[1 << 16];
        int n;
        while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        in.close();
        out.close();
    }

    /** 打开当前选择的管理器（跟随「管理器」那一行，不写死包名）。 */
    private void openManager() {
        String pkg = mgrPkg;
        if ((pkg == null || pkg.isEmpty()) && !managers.isEmpty()) pkg = managers.get(0)[0];
        if (pkg == null || pkg.isEmpty()) {
            toast("还没选管理器，请手动打开");
            return;
        }
        final String p = pkg;
        exec("A=$(cmd package resolve-activity --brief -c android.intent.category.LAUNCHER "
                + p + " 2>/dev/null | tail -1); "
                + "[ -n \"$A\" ] && am start -n \"$A\" 2>&1 || echo OPEN_FAIL", new Callback() {
            public void onDone(String out) {
                if (out.contains("OPEN_FAIL")) {
                    toast("请手动打开 " + mgrLabel(p) + "（可能在隐藏文件夹）");
                } else {
                    toast("已打开 " + mgrLabel(p));
                }
            }
        });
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

    /** 流式读取 Shizuku shell 输出，适合 143466 这种分钟级 harness。 */
    private void execStream(final String cmd, final Callback cb) {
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
                        while ((line = br.readLine()) != null) {
                            sb.append(line).append('\n');
                            final String l = line;
                            ui.post(new Runnable() {
                                public void run() { appendLog(l + "\n"); }
                            });
                        }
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

    private String val(String out, String key, String def) {
        for (String l : out.split("\n")) {
            String t = l.trim();
            if (t.startsWith(key)) return t.substring(key.length()).trim();
        }
        return def;
    }

    private void appendLog(String s) {
        String cur = logView.getText().toString();
        if (cur.startsWith("等待操作")) cur = "";
        String t = cur + s;
        if (t.length() > 500000) t = t.substring(t.length() - 500000);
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
                    "143466 log", logView.getText().toString()));
            toast("日志已复制（" + logView.getText().length() + " 字符）");
        } catch (Throwable t) { toast("复制失败：" + t); }
    }

    private void loadPrevLog() {
        try {
            File f = logFile();
            if (!f.exists()) return;
            long len = f.length();
            if (len <= 0) return;
            FileInputStream in = new FileInputStream(f);
            byte[] b = new byte[(int) Math.min(len, 500000)];
            int n = in.read(b);
            in.close();
            if (n > 0) {
                String t = new String(b, 0, n, "UTF-8");
                logView.setText(t);
            }
        } catch (Throwable ignored) { }
    }

    private void toast(String s) {
        Toast.makeText(this, s, Toast.LENGTH_SHORT).show();
    }
}
