package com.ki123e.root;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import moe.shizuku.server.IRemoteProcess;
import moe.shizuku.server.IShizukuService;
import rikka.shizuku.Shizuku;
import rikka.shizuku.ShizukuBinderWrapper;

/**
 * root · Shizuku shell 版 CVE-2026-143204。
 *
 * 不直接以 untrusted_app 域跑漏洞；通过 Shizuku 的 shell 身份运行已经
 * 真机验证成功的 143204 二进制（b7778405…，5.31s 那一版的 shell 链路）。
 * App 只负责：打包/deploy 资源、通过 Shizuku newProcess 启动 shell 脚本、
 * 实时显示日志、统计点击到 KSU Live / 启动 FinaSU 的耗时。
 */
public class MainActivity extends Activity {
    private static final String DIR = "/data/local/tmp/uar143204";
    private static final int REQ = 4202;
    private static final String TARGET_RELEASE =
            "6.12.81-android16-6-g84df9a467c3b-abogki592481371-4k";
    private static final String[] ASSETS = {
            "uar", "uar_profile.json", "ksyms_raw.txt", "run.sh"
    };
    private static final String PREFS = "root_shizuku";
    private static final String PREF_AUTO_OPEN = "auto_open_manager";
    private static final long SETTLE_MS = 1500L;
    private static final String[] MANAGER_PKGS = {
            "com.sukisu.nova",
            "com.sukisu.ultra",
            "com.rifsxd.ksunext",
            "me.weishu.kernelsu",
            "com.resukisu.resukisu",
            "me.yuki.fina",
            "org.rouyashiki.yukisu"
    };
    private static final String[] MANAGER_LABELS = {
            "SukiSU Nova", "SukiSU Ultra", "KernelSU Next", "KernelSU",
            "ReSukiSU", "FinaSU", "YukiSU"
    };

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final Object logLock = new Object();
    private final StringBuilder pendingLog = new StringBuilder();
    private boolean logFlushScheduled;
    private final Runnable logFlushRunnable = new Runnable() {
        @Override
        public void run() {
            String s;
            synchronized (logLock) {
                logFlushScheduled = false;
                if (pendingLog.length() == 0) return;
                s = pendingLog.toString();
                pendingLog.setLength(0);
            }
            logView.append(s);
            logScroll.post(new Runnable() {
                @Override
                public void run() {
                    logScroll.fullScroll(View.FOCUS_DOWN);
                }
            });
        }
    };

    private TextView statusShizuku;
    private TextView statusKernel;
    private TextView statusKsu;
    private TextView statusSu;
    private TextView statusMgr;
    private TextView subTitle;
    private TextView statusView;
    private TextView elapsedView;
    private TextView logView;
    private ScrollView logScroll;
    private Button runButton;
    private Button openManagerButton;
    private Button copyLogButton;
    private CheckBox autoOpenCheck;
    private FileOutputStream logOut;
    private Runnable ticker;

    private volatile boolean running;
    private volatile long clickStartElapsed;
    private volatile long rootMs = -1;
    private volatile long lateMs = -1;
    private volatile long doneMs = -1;
    private volatile long launchMs = -1;
    private volatile boolean sawRoot;
    private volatile boolean sawLate;
    private volatile boolean sawFail;
    private volatile String mgrPkg = "";
    private boolean shizukuOk;
    private boolean loaded;
    private boolean suOk;
    private String kernel = "";

    /* ---------------- UI helpers ---------------- */

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private TextView text(String s, float sp, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    private LinearLayout card() {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.WHITE);
        bg.setCornerRadius(dp(14));
        c.setBackground(bg);
        c.setPadding(dp(16), dp(10), dp(16), dp(10));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(10);
        c.setLayoutParams(lp);
        return c;
    }

    private TextView statusRow(LinearLayout parent, String label) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, dp(3), 0, dp(3));
        TextView l = text(label, 13.5f, 0xFF68717A, false);
        l.setWidth(dp(88));
        TextView v = text("…", 13.5f, 0xFF202820, false);
        row.addView(l);
        row.addView(v);
        parent.addView(row);
        return v;
    }

    private View buildPage() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(16), dp(14), dp(16), dp(14));
        root.setBackgroundColor(0xFFF3F5F7);

        TextView title = text("root", 28, 0xFF111820, true);
        root.addView(title);

        subTitle = text("CVE-2026-143204 · Shizuku shell 模式", 12.5f,
                0xFF5B6670, false);
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        slp.topMargin = dp(2);
        root.addView(subTitle, slp);

        LinearLayout statusCard = card();
        statusShizuku = statusRow(statusCard, "Shizuku");
        statusKernel = statusRow(statusCard, "内核");
        statusKsu = statusRow(statusCard, "KernelSU");
        statusSu = statusRow(statusCard, "su");
        statusMgr = statusRow(statusCard, "管理器");
        root.addView(statusCard);

        runButton = new Button(this);
        runButton.setText("初始化…");
        runButton.setAllCaps(false);
        runButton.setTextSize(17);
        runButton.setEnabled(false);
        LinearLayout.LayoutParams bl = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(54));
        bl.topMargin = dp(8);
        root.addView(runButton, bl);
        runButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                onMainButton();
            }
        });

        statusView = text("就绪", 12.5f, 0xFF202820, false);
        root.addView(statusView);

        elapsedView = text("耗时: --", 12, 0xFF5B6670, false);
        root.addView(elapsedView);

        autoOpenCheck = new CheckBox(this);
        autoOpenCheck.setText("成功后自动打开 FinaSU（等待 1.5s 稳定）");
        autoOpenCheck.setTextSize(12);
        autoOpenCheck.setTextColor(0xFF202820);
        autoOpenCheck.setChecked(getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getBoolean(PREF_AUTO_OPEN, true));
        autoOpenCheck.setOnCheckedChangeListener(
                new android.widget.CompoundButton.OnCheckedChangeListener() {
                    @Override
                    public void onCheckedChanged(android.widget.CompoundButton b, boolean c) {
                        getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                                .putBoolean(PREF_AUTO_OPEN, c).apply();
                    }
                });
        root.addView(autoOpenCheck);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        openManagerButton = new Button(this);
        openManagerButton.setText("打开 FinaSU");
        openManagerButton.setAllCaps(false);
        openManagerButton.setEnabled(false);
        openManagerButton.setLayoutParams(new LinearLayout.LayoutParams(0, dp(42), 1f));
        openManagerButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openManager();
            }
        });
        row.addView(openManagerButton);
        copyLogButton = new Button(this);
        copyLogButton.setText("复制日志");
        copyLogButton.setAllCaps(false);
        copyLogButton.setLayoutParams(new LinearLayout.LayoutParams(0, dp(42), 1f));
        copyLogButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                copyLog();
            }
        });
        row.addView(copyLogButton);
        root.addView(row);

        logScroll = new ScrollView(this);
        logScroll.setFillViewport(true);
        LinearLayout.LayoutParams scLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        scLp.topMargin = dp(6);
        root.addView(logScroll, scLp);

        logView = text("等待操作…", 10, 0xFF202820, false);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setHorizontallyScrolling(false);
        logView.setPadding(dp(8), dp(8), dp(8), dp(8));
        logView.setBackgroundColor(Color.WHITE);
        logScroll.addView(logView);

        return root;
    }

    /* ---------------- lifecycle ---------------- */

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        View page = buildPage();
        setContentView(page, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        Shizuku.addRequestPermissionResultListener(
                new Shizuku.OnRequestPermissionResultListener() {
                    @Override
                    public void onRequestPermissionResult(int requestCode, int grantResult) {
                        refresh();
                    }
                });
        detectManagers();
        loadPrevLog();
        refresh();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (!running) refresh();
    }

    /* ---------------- Shizuku ---------------- */

    private boolean shizukuReady() {
        try {
            return Shizuku.pingBinder()
                    && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable t) {
            return false;
        }
    }

    private void requestShizuku() {
        try {
            if (!Shizuku.pingBinder()) {
                toast("Shizuku 未运行：请先启动 Shizuku（adb / 无线调试）");
                return;
            }
            Shizuku.requestPermission(REQ);
        } catch (Throwable t) {
            toast("请求 Shizuku 权限失败: " + t);
        }
    }

    private IShizukuService service() {
        return IShizukuService.Stub.asInterface(
                new ShizukuBinderWrapper(Shizuku.getBinder()));
    }

    interface LineCb {
        void onLine(String line);
    }

    interface DoneCb {
        void onDone(int rc, String output, String error);
    }

    private void execCmd(final String cmd, final LineCb lineCb, final DoneCb doneCb) {
        new Thread(new Runnable() {
            @Override
            public void run() {
                StringBuilder sb = new StringBuilder();
                int rc = -1;
                String err = null;
                try {
                    IShizukuService svc = service();
                    IRemoteProcess p = svc.newProcess(
                            new String[]{"/system/bin/sh", "-c", cmd}, null, null);
                    if (p == null) throw new IOException("Shizuku 返回空进程");
                    ParcelFileDescriptor pfd = p.getInputStream();
                    BufferedReader br = new BufferedReader(new InputStreamReader(
                            new ParcelFileDescriptor.AutoCloseInputStream(pfd),
                            StandardCharsets.UTF_8));
                    String line;
                    while ((line = br.readLine()) != null) {
                        sb.append(line).append('\n');
                        if (lineCb != null) lineCb.onLine(line);
                    }
                    try {
                        rc = p.waitFor();
                    } catch (Throwable t) {
                        err = String.valueOf(t);
                    }
                } catch (Throwable t) {
                    err = String.valueOf(t);
                }
                final int frc = rc;
                final String out = sb.toString();
                final String ferr = err;
                ui.post(new Runnable() {
                    @Override
                    public void run() {
                        if (doneCb != null) doneCb.onDone(frc, out, ferr);
                    }
                });
            }
        }, "shizuku-exec").start();
    }

    private void refresh() {
        if (running) return;
        shizukuOk = shizukuReady();
        detectManagers();
        if (!shizukuOk) {
            statusShizuku.setText("未授权/未运行");
            statusShizuku.setTextColor(0xFFB23A3A);
            statusKernel.setText("—");
            statusKsu.setText("—");
            statusSu.setText("—");
            statusMgr.setText(mgrLabel(mgrPkg));
            runButton.setText("先启动并授权 Shizuku");
            runButton.setEnabled(true);
            openManagerButton.setEnabled(false);
            elapsedView.setText("耗时: --");
            if (kernel.isEmpty()) {
                kernel = System.getProperty("os.version", "");
                subTitle.setText("CVE-2026-143204 · Shizuku shell 模式 · " + kernel);
            }
            return;
        }
        statusShizuku.setText("已授权");
        statusShizuku.setTextColor(0xFF2F7D32);
        if (kernel.isEmpty()) kernel = System.getProperty("os.version", "");
        subTitle.setText("CVE-2026-143204 · Shizuku shell 模式 · " + kernel);

        String cmd = "echo K=$(uname -r); "
                + "echo M=$(getprop ro.product.model); "
                + "echo L=$(grep -c '^kernelsu ' /proc/modules 2>/dev/null); "
                + "echo S=$(su -c id 2>/dev/null | grep -c uid=0); "
                + "echo U=$(cut -d' ' -f1 /proc/uptime 2>/dev/null) 2>&1";
        execCmd(cmd, null, new DoneCb() {
            @Override
            public void onDone(int rc, String output, String error) {
                String k = val(output, "K=", "");
                String m = val(output, "M=", "");
                String l = val(output, "L=", "0");
                String s = val(output, "S=", "0");
                String u = val(output, "U=", "");
                if (!k.isEmpty()) {
                    kernel = k;
                    subTitle.setText("CVE-2026-143204 · Shizuku shell · "
                            + (m.isEmpty() ? "" : m + " · ") + kernel
                            + (u.isEmpty() ? "" : " · uptime " + u + "s"));
                }
                statusKernel.setText(k.isEmpty() ? "未知"
                        : (k.equals(TARGET_RELEASE) ? "6.12.81 匹配" : "不匹配"));
                statusKernel.setTextColor(k.equals(TARGET_RELEASE) ? 0xFF2F7D32
                        : 0xFFB23A3A);
                loaded = parsePositive(l);
                suOk = parsePositive(s);
                statusKsu.setText(loaded ? "Live" : "未加载");
                statusKsu.setTextColor(loaded ? 0xFF2F7D32 : 0xFFB23A3A);
                statusSu.setText(suOk ? "可用" : "不可用");
                statusSu.setTextColor(suOk ? 0xFF2F7D32 : 0xFFB23A3A);
                statusMgr.setText(mgrLabel(mgrPkg) + (mgrPkg.isEmpty() ? "" : " ▾"));
                statusMgr.setTextColor(mgrPkg.isEmpty() ? 0xFFB23A3A : 0xFF2F7D32);
                if (!k.isEmpty() && !k.equals(TARGET_RELEASE)) {
                    runButton.setText("内核不匹配");
                    runButton.setEnabled(false);
                } else if (running) {
                    runButton.setEnabled(false);
                } else if (loaded && suOk) {
                    runButton.setText("已提权 · 打开管理器");
                    runButton.setEnabled(true);
                } else if (loaded) {
                    runButton.setText("模块已加载 · 重新检查");
                    runButton.setEnabled(true);
                } else {
                    runButton.setText("一键提权");
                    runButton.setEnabled(true);
                }
                openManagerButton.setEnabled(loaded || sawRoot);
            }
        });
    }

    private static boolean parsePositive(String s) {
        try { return Integer.parseInt(s.trim()) > 0; }
        catch (Throwable t) { return false; }
    }

    private String val(String out, String key, String def) {
        for (String line : out.split("\n")) {
            String t = line.trim();
            if (t.startsWith(key)) return t.substring(key.length()).trim();
        }
        return def;
    }

    /* ---------------- managers ---------------- */

    private void detectManagers() {
        String found = "";
        for (String pkg : MANAGER_PKGS) {
            try {
                getPackageManager().getApplicationInfo(pkg, 0);
                found = pkg;
                break;
            } catch (Throwable ignored) { }
        }
        if (!found.isEmpty()) mgrPkg = found;
        if (statusMgr != null) {
            statusMgr.setText(mgrPkg.isEmpty() ? "未检测到" : mgrLabel(mgrPkg));
            statusMgr.setTextColor(mgrPkg.isEmpty() ? 0xFFB23A3A : 0xFF2F7D32);
        }
    }

    private String mgrLabel(String pkg) {
        for (int i = 0; i < MANAGER_PKGS.length; i++) {
            if (MANAGER_PKGS[i].equals(pkg)) return MANAGER_LABELS[i];
        }
        return pkg == null || pkg.isEmpty() ? "未检测到" : pkg;
    }

    private void parseManagerFromLine(String line) {
        String marker = "late manager=";
        int p = line.indexOf(marker);
        if (p < 0) return;
        String rest = line.substring(p + marker.length());
        int e = rest.indexOf(' ');
        if (e >= 0) rest = rest.substring(0, e);
        rest = rest.trim();
        if (!rest.isEmpty() && !rest.equals(mgrPkg)) {
            mgrPkg = rest;
            final String pkg = rest;
            ui.post(new Runnable() {
                @Override
                public void run() {
                    statusMgr.setText(mgrLabel(pkg) + " ▾");
                    statusMgr.setTextColor(0xFF2F7D32);
                }
            });
        }
    }

    private void openManager() {
        if (mgrPkg == null || mgrPkg.isEmpty()) {
            toast("没有可用的 FinaSU/KernelSU 管理器");
            return;
        }
        try {
            Intent intent = getPackageManager().getLaunchIntentForPackage(mgrPkg);
            if (intent == null) {
                appendLog("无法获取管理器启动 Intent: " + mgrPkg);
                return;
            }
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            startActivity(intent);
            launchMs = elapsedMs();
            appendLog("已拉起管理器 " + mgrPkg + "（点击后 " + fmt(launchMs) + "）");
            updateElapsed(fmt(launchMs));
        } catch (Throwable t) {
            appendLog("拉起管理器失败: " + t);
        }
    }

    /* ---------------- root flow ---------------- */

    private void onMainButton() {
        if (!shizukuOk) {
            requestShizuku();
            return;
        }
        if (running) return;
        if (loaded && suOk) {
            openManager();
            return;
        }
        startRoot();
    }

    private void startRoot() {
        if (running) return;
        running = true;
        sawRoot = false;
        sawLate = false;
        sawFail = false;
        rootMs = -1;
        lateMs = -1;
        doneMs = -1;
        launchMs = -1;
        clickStartElapsed = SystemClock.elapsedRealtime();
        runButton.setEnabled(false);
        openManagerButton.setEnabled(false);
        statusView.setText("准备部署 143204…");
        elapsedView.setText("耗时: 0.00 s");
        setLogText("");
        openLogFile();
        appendLog("root · Shizuku shell 模式");
        appendLog("kernel=" + kernel + " manager=" + mgrPkg);
        startTicker();

        deploy(new DoneCb() {
            @Override
            public void onDone(int rc, String output, String error) {
                appendLog(output);
                if (error != null) appendLog("deploy 错误: " + error);
                if (output.contains("DEPLOY_OK")) {
                    appendLog("部署完成，开始运行 143204 …");
                    runNative();
                } else {
                    appendLog("部署失败");
                    statusView.setText("部署失败");
                    finishRun(false);
                }
            }
        });
    }

    private void deploy(final DoneCb doneCb) {
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    File outside = getExternalFilesDir(null);
                    if (outside == null) throw new IOException("external files dir null");
                    File kit = new File(outside, "kit");
                    if (!kit.exists() && !kit.mkdirs()) {
                        throw new IOException("cannot create " + kit);
                    }
                    for (String name : ASSETS) {
                        copyAsset(name, new File(kit, name));
                    }
                    String kitPath = kit.getAbsolutePath();
                    String cmd = "exec 2>&1\n"
                            + "KIT='" + kitPath + "'\n"
                            + "mkdir -p " + DIR + " 2>&1 || exit 1\n"
                            + "cp -f \"$KIT/uar\" " + DIR + "/uar 2>&1 || exit 1\n"
                            + "cp -f \"$KIT/uar_profile.json\" " + DIR
                            + "/uar_profile.json 2>&1 || exit 1\n"
                            + "cp -f \"$KIT/run.sh\" " + DIR + "/run.sh 2>&1 || exit 1\n"
                            + "cp -f \"$KIT/ksyms_raw.txt\" /data/local/tmp/ksyms_raw.txt 2>&1 || exit 1\n"
                            + "chmod 755 " + DIR + "/uar " + DIR + "/run.sh 2>&1 || exit 1\n"
                            + "echo DEPLOY_OK\n";
                    execCmd(cmd, null, doneCb);
                } catch (Throwable t) {
                    final String err = String.valueOf(t);
                    ui.post(new Runnable() {
                        @Override
                        public void run() {
                            doneCb.onDone(-1, "", err);
                        }
                    });
                }
            }
        }, "deploy").start();
    }

    private void copyAsset(String name, File dst) throws IOException {
        InputStream in = getAssets().open(name);
        FileOutputStream out = new FileOutputStream(dst);
        byte[] buf = new byte[65536];
        int n;
        try {
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        } finally {
            try { in.close(); } catch (IOException ignored) { }
            out.close();
        }
    }

    private void runNative() {
        String cmd = "sh " + DIR + "/run.sh 2>&1";
        execCmd(cmd, new LineCb() {
            @Override
            public void onLine(String line) {
                appendLog(line);
                parseManagerFromLine(line);
                if (line.contains("ROOT_OK")) {
                    sawRoot = true;
                    if (rootMs < 0) rootMs = elapsedMs();
                    setStatus("已输出 ROOT_OK（" + fmt(rootMs) + "），等待收尾…");
                }
                if (line.contains("LATE_LOAD_END live=1")) {
                    sawLate = true;
                    if (lateMs < 0) lateMs = elapsedMs();
                    setStatus("FinaSU/KernelSU Live（点击后 " + fmt(lateMs) + "）");
                }
                if (line.contains("LATE_LOAD_END live=0")) {
                    appendLog("（late-load 未成功）");
                }
                if (line.contains("VERIFY_FAIL")) {
                    sawFail = true;
                    setStatus("失败：VERIFY_FAIL（点击后 " + fmt(elapsedMs()) + "）");
                }
            }
        }, new DoneCb() {
            @Override
            public void onDone(int rc, String output, String error) {
                doneMs = elapsedMs();
                if (error != null) appendLog("native 错误: " + error);
                appendLog("native 退出码=" + rc + "，耗时=" + fmt(doneMs));
                if (sawRoot && sawLate) {
                    setStatus("成功：ROOT_OK + KSU Live");
                } else if (sawRoot) {
                    setStatus("提权成功，但 late-load 未完成");
                } else if (sawFail) {
                    setStatus("失败：VERIFY_FAIL");
                } else {
                    setStatus("未确认 root 成功");
                }
                boolean autoOpen = getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                        .getBoolean(PREF_AUTO_OPEN, true);
                if (sawRoot && sawLate && autoOpen && mgrPkg != null && !mgrPkg.isEmpty()) {
                    appendLog("等待 1.5s 让 KSU 稳定后打开管理器…");
                    setStatus("KSU Live，" + (SETTLE_MS / 1000.0) + "s 后打开管理器");
                    ui.postDelayed(new Runnable() {
                        @Override
                        public void run() {
                            openManager();
                            finishRun(sawRoot && sawLate);
                            refresh();
                        }
                    }, SETTLE_MS);
                } else {
                    finishRun(sawRoot && sawLate);
                    refresh();
                }
            }
        });
    }

    private void finishRun(boolean success) {
        if (!running) return;
        running = false;
        stopTicker();
        appendLog(timingSummary());
        updateFinalTiming();
        if (success) {
            setStatus("完成：KSU Live " + fmt(lateMs)
                    + "，管理器启动 " + fmt(launchMs));
        }
        runButton.setEnabled(true);
        openManagerButton.setEnabled(success || loaded);
        closeLogFile();
    }

    private void setLogText(final String s) {
        synchronized (logLock) {
            pendingLog.setLength(0);
        }
        ui.post(new Runnable() {
            @Override
            public void run() {
                logView.setText(s);
                logScroll.post(new Runnable() {
                    @Override
                    public void run() {
                        logScroll.fullScroll(View.FOCUS_DOWN);
                    }
                });
            }
        });
    }

    private void appendLog(final String text) {
        final StringBuilder block = new StringBuilder();
        long ms = elapsedMs();
        for (String part : text.split("\n", -1)) {
            block.append(String.format(Locale.US, "[%7.2fs] %s\n",
                    ms / 1000.0, part));
        }
        String stamped = block.toString();
        writeLogFile(stamped);
        synchronized (logLock) {
            pendingLog.append(stamped);
            if (!logFlushScheduled) {
                logFlushScheduled = true;
                ui.postDelayed(logFlushRunnable, 150);
            }
        }
    }

    private void setStatus(final String s) {
        ui.post(new Runnable() {
            @Override
            public void run() {
                statusView.setText(s);
            }
        });
    }

    private void updateElapsed(final String s) {
        ui.post(new Runnable() {
            @Override
            public void run() {
                elapsedView.setText("耗时: " + s);
            }
        });
    }

    private void updateFinalTiming() {
        final String s = "ROOT " + fmt(rootMs) + " | KSU " + fmt(lateMs)
                + " | FinaSU " + fmt(launchMs) + " | native " + fmt(doneMs);
        ui.post(new Runnable() {
            @Override
            public void run() {
                elapsedView.setText("耗时: " + s);
            }
        });
    }

    private String timingSummary() {
        return "==== 耗时统计 ====\n"
                + "点击 -> ROOT_OK: " + fmt(rootMs) + "\n"
                + "点击 -> KSU Live: " + fmt(lateMs) + "\n"
                + "点击 -> 管理器启动: " + fmt(launchMs) + "\n"
                + "点击 -> native 结束: " + fmt(doneMs);
    }

    private long elapsedMs() {
        if (clickStartElapsed == 0) return 0;
        return SystemClock.elapsedRealtime() - clickStartElapsed;
    }

    private static String fmt(long ms) {
        if (ms < 0) return "--";
        return String.format(Locale.US, "%.2f s", ms / 1000.0);
    }

    private void startTicker() {
        stopTicker();
        ticker = new Runnable() {
            @Override
            public void run() {
                if (!running) return;
                elapsedView.setText("耗时: " + fmt(elapsedMs()));
                ui.postDelayed(this, 250);
            }
        };
        ui.post(ticker);
    }

    private void stopTicker() {
        if (ticker != null) {
            ui.removeCallbacks(ticker);
            ticker = null;
        }
    }

    /* ---------------- logs ---------------- */

    private File logFile() {
        File dir = getExternalFilesDir(null);
        return new File(dir == null ? getFilesDir() : dir, "last-run.txt");
    }

    private void openLogFile() {
        synchronized (logLock) {
            closeLogFileLocked();
            try {
                logOut = new FileOutputStream(logFile(), false);
                writeLogFileLocked("# boot=" + readBootId() + " kernel=" + kernel + "\n");
            } catch (Throwable ignored) { }
        }
    }

    private void writeLogFile(String s) {
        synchronized (logLock) {
            writeLogFileLocked(s);
        }
    }

    private void writeLogFileLocked(String s) {
        if (logOut == null) return;
        try {
            logOut.write(s.getBytes(StandardCharsets.UTF_8));
            logOut.flush();
        } catch (Throwable ignored) { }
    }

    private void closeLogFile() {
        synchronized (logLock) {
            closeLogFileLocked();
        }
    }

    private void closeLogFileLocked() {
        if (logOut != null) {
            try { logOut.close(); } catch (Throwable ignored) { }
            logOut = null;
        }
    }

    private void loadPrevLog() {
        try {
            File f = logFile();
            if (!f.exists()) return;
            byte[] b = new byte[(int) Math.min(f.length(), 16384)];
            FileInputStream in = new FileInputStream(f);
            int n = in.read(b);
            in.close();
            if (n > 0) {
                String t = new String(b, 0, n, StandardCharsets.UTF_8);
                if (t.length() > 8000) t = t.substring(t.length() - 8000);
                logView.setText("==== 上次日志 ====\n" + t);
                logScroll.post(new Runnable() {
                    @Override
                    public void run() {
                        logScroll.fullScroll(View.FOCUS_DOWN);
                    }
                });
            }
        } catch (Throwable ignored) { }
    }

    private String readBootId() {
        try (BufferedReader br = new BufferedReader(new InputStreamReader(
                new FileInputStream("/proc/sys/kernel/random/boot_id"),
                StandardCharsets.UTF_8))) {
            String line = br.readLine();
            return line == null ? "" : line.trim();
        } catch (Throwable t) {
            return "";
        }
    }

    private void copyLog() {
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            cm.setPrimaryClip(ClipData.newPlainText("root log", logView.getText()));
            toast("日志已复制");
        } catch (Throwable t) {
            toast("复制失败: " + t.getMessage());
        }
    }

    private void toast(String s) {
        Toast.makeText(this, s, Toast.LENGTH_SHORT).show();
    }
}
