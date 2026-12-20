package com.ki123e.root;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ContentValues;
import android.content.ContentResolver;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.provider.MediaStore;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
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
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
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
    private static final String DIR_143204 = "/data/local/tmp/uar143204";
    private static final String DIR_143204_FAST = "/data/local/tmp/uar204fast";
    private static final String DIR_99235 = "/data/local/tmp/r99235";
    private static final String DIR_99490 = "/data/local/tmp/chain99490";
    private static final String CHAIN_143204 = "143204";
    private static final String CHAIN_99235 = "99235";
    private static final String CHAIN_99490 = "99490";
    private static final int REQ = 4202;
    private static final String TARGET_RELEASE =
            "6.12.81-android16-6-g84df9a467c3b-abogki592481371-4k";
    private static final String[] ASSETS_143204 = {
            "chain143204/uar", "chain143204/uar_profile.json",
            "chain143204/ksyms_raw.txt", "chain143204/run.sh"
    };
    private static final String[] ASSETS_143204_FAST = {
            "chain143204fast/uar204_fast",
            "chain143204fast/uar204_pd2505_61281.profile",
            "chain143204fast/uar_root_payload",
            "chain143204fast/run.sh"
    };
    private static final String[] ASSETS_99235 = {
            "chain99235/run.sh", "chain99235/cve99235",
            "chain99235/cve99235_profile.txt", "chain99235/exp_leak",
            "chain99235/profile.json", "chain99235/kopatch",
            "chain99235/ko-syms-full.txt.gz"
    };
    private static final String[] ASSETS_99490 = {
            "chain99490/p3pd2505", "chain99490/run.sh"
    };
    private static final String PREFS = "root_shizuku";
    private static final String PREF_AUTO_OPEN = "auto_open_manager";
    private static final String PREF_FAST143204 = "fast_143204";
    private static final String PREF_CHAIN = "chain";
    private static final String PREF_MANAGER = "manager";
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
    private TextView chainNote;
    private TextView statusView;
    private TextView elapsedView;
    private TextView logView;
    private ScrollView logScroll;
    private Button runButton;
    private Button openManagerButton;
    private Button copyLogButton;
    private Button clearLogButton;
    private CheckBox autoOpenCheck;
    private CheckBox fast143204Check;
    private RadioGroup chainGroup;
    private RadioButton chain143204;
    private RadioButton chain99235;
    private RadioButton chain99490;
    private FileOutputStream logOut;
    private FileOutputStream archiveOut;
    private File archiveFile;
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
    private volatile boolean suNone;
    private volatile String mgrPkg = "";
    private volatile String selectedChain = CHAIN_143204;
    private volatile String activeChain = CHAIN_143204;
    private volatile boolean activeFast;
    private volatile boolean fast143204;
    private final java.util.List<String> managers = new java.util.ArrayList<>();
    private boolean shizukuOk;
    private boolean loaded;
    private boolean suOk;
    private long uptimeSec = -1;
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

        chainGroup = new RadioGroup(this);
        chainGroup.setOrientation(LinearLayout.HORIZONTAL);
        chain143204 = new RadioButton(this);
        chain143204.setText("143204");
        chain143204.setTextSize(12.5f);
        chain143204.setId(View.generateViewId());
        chain99235 = new RadioButton(this);
        chain99235.setText("99235");
        chain99235.setTextSize(12.5f);
        chain99235.setId(View.generateViewId());
        chain99490 = new RadioButton(this);
        chain99490.setText("99490");
        chain99490.setTextSize(12.5f);
        chain99490.setId(View.generateViewId());
        chainGroup.addView(chain143204);
        chainGroup.addView(chain99235);
        chainGroup.addView(chain99490);
        chainGroup.setOnCheckedChangeListener(
                new RadioGroup.OnCheckedChangeListener() {
                    @Override
                    public void onCheckedChanged(RadioGroup g, int checkedId) {
                        if (running) return;
                        if (checkedId == chain99235.getId()) {
                            selectedChain = CHAIN_99235;
                        } else if (checkedId == chain99490.getId()) {
                            selectedChain = CHAIN_99490;
                        } else {
                            selectedChain = CHAIN_143204;
                        }
                        getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                                .putString(PREF_CHAIN, selectedChain).apply();
                        updateChainUi();
                    }
                });
        if (CHAIN_99490.equals(selectedChain)) {
            chain99490.setChecked(true);
        } else if (CHAIN_99235.equals(selectedChain)) {
            chain99235.setChecked(true);
        } else {
            chain143204.setChecked(true);
        }
        LinearLayout.LayoutParams cgl = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cgl.topMargin = dp(2);
        root.addView(chainGroup, cgl);

        chainNote = text("", 11.5f, 0xFF5B6670, false);
        root.addView(chainNote);

        LinearLayout statusCard = card();
        statusShizuku = statusRow(statusCard, "Shizuku");
        statusKernel = statusRow(statusCard, "内核");
        statusKsu = statusRow(statusCard, "KernelSU");
        statusSu = statusRow(statusCard, "su");
        statusMgr = statusRow(statusCard, "管理器");
        statusMgr.setClickable(true);
        statusMgr.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showManagerPicker();
            }
        });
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
        autoOpenCheck.setText("成功后自动打开管理器（等待 1.5s 稳定）");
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

        fast143204Check = new CheckBox(this);
        fast143204Check.setText("143204 使用 UAR204 快速链（实验，优先压速度）");
        fast143204Check.setTextSize(12);
        fast143204Check.setTextColor(0xFF202820);
        fast143204Check.setChecked(getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getBoolean(PREF_FAST143204, true));
        fast143204Check.setOnCheckedChangeListener(
                new android.widget.CompoundButton.OnCheckedChangeListener() {
                    @Override
                    public void onCheckedChanged(android.widget.CompoundButton b, boolean c) {
                        fast143204 = c;
                        getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                                .putBoolean(PREF_FAST143204, c).apply();
                        updateChainUi();
                    }
                });
        root.addView(fast143204Check);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        openManagerButton = new Button(this);
        openManagerButton.setText("打开管理器");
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
        clearLogButton = new Button(this);
        clearLogButton.setText("清空日志");
        clearLogButton.setAllCaps(false);
        clearLogButton.setLayoutParams(new LinearLayout.LayoutParams(0, dp(42), 1f));
        clearLogButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                clearLog();
            }
        });
        row.addView(clearLogButton);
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
        selectedChain = getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString(PREF_CHAIN, CHAIN_143204);
        if (!CHAIN_99235.equals(selectedChain) &&
            !CHAIN_99490.equals(selectedChain)) {
            selectedChain = CHAIN_143204;
        }
        fast143204 = getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getBoolean(PREF_FAST143204, true);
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
        updateChainUi();
        refresh();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (!running) refresh();
    }

    @Override
    protected void onDestroy() {
        closeLogFile();
        super.onDestroy();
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
            updateMgrUi();
            runButton.setText("先启动并授权 Shizuku");
            runButton.setEnabled(true);
            openManagerButton.setEnabled(false);
            elapsedView.setText("耗时: --");
            if (kernel.isEmpty()) {
                kernel = System.getProperty("os.version", "");
            }
            updateChainUi();
            return;
        }
        statusShizuku.setText("已授权");
        statusShizuku.setTextColor(0xFF2F7D32);
        if (kernel.isEmpty()) kernel = System.getProperty("os.version", "");
        updateChainUi();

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
                }
                if (!u.isEmpty()) {
                    try { uptimeSec = Long.parseLong(u.trim()); }
                    catch (Throwable ignored) { }
                }
                updateChainUi();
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
                updateMgrUi();
                if (!k.isEmpty() && !k.equals(TARGET_RELEASE)) {
                    runButton.setText("内核不匹配");
                    runButton.setEnabled(false);
                } else if (running) {
                    runButton.setEnabled(false);
                } else if (loaded && suOk) {
                    runButton.setText("已提权 · 打开管理器");
                    runButton.setEnabled(true);
                } else if (loaded) {
                    runButton.setText("模块已加载但 su 不可用，请重启");
                    runButton.setEnabled(false);
                } else {
                    runButton.setText("一键提权");
                    runButton.setEnabled(true);
                }
                openManagerButton.setEnabled(loaded || sawRoot || sawLate);
            }
        });
    }

    private String chainCve() {
        if (CHAIN_99235.equals(selectedChain)) return "CVE-2026-99235";
        if (CHAIN_99490.equals(selectedChain)) return "CVE-2026-99490";
        return "CVE-2026-143204";
    }

    private void updateChainUi() {
        if (chainNote == null) return;
        if (fast143204Check != null) {
            fast143204Check.setVisibility(CHAIN_143204.equals(selectedChain)
                    ? View.VISIBLE : View.GONE);
        }
        String note;
        if (CHAIN_99490.equals(selectedChain)) {
            note = "99490：Wacom/UHID fast path（S23+inproc restore，约1s；需 clean boot）";
        } else if (CHAIN_99235.equals(selectedChain)) {
            note = "99235：tracefs 链路，需 uptime ≥180s，成功后做 KSU 收尾/策略修复";
            if (uptimeSec >= 0 && uptimeSec < 180) {
                note += "（当前 " + uptimeSec + "s）";
            }
        } else {
            note = fast143204
                    ? "143204：UAR204 快速链（tracefs + sock_rmem_free + ptrace，实验）"
                    : "143204：目标 fast path（10 项 Stage B 优先表），与工作版 app-143204 部署一致";
        }
        if (loaded && suOk) note += " · 已提权，切换链路需重启";
        chainNote.setText(note);
        subTitle.setText(chainCve() + " · Shizuku shell"
                + (kernel.isEmpty() ? "" : " · " + kernel));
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
        managers.clear();
        for (String pkg : MANAGER_PKGS) {
            try {
                getPackageManager().getApplicationInfo(pkg, 0);
                managers.add(pkg);
            } catch (Throwable ignored) { }
        }
        String saved = getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString(PREF_MANAGER, "");
        if (!saved.isEmpty() && managers.contains(saved)) {
            mgrPkg = saved;
        } else if (mgrPkg == null || !managers.contains(mgrPkg)) {
            mgrPkg = managers.isEmpty() ? "" : managers.get(0);
        }
        updateMgrUi();
    }

    private String mgrLabel(String pkg) {
        for (int i = 0; i < MANAGER_PKGS.length; i++) {
            if (MANAGER_PKGS[i].equals(pkg)) return MANAGER_LABELS[i];
        }
        return pkg == null || pkg.isEmpty() ? "未检测到" : pkg;
    }

    private void updateMgrUi() {
        if (statusMgr == null) return;
        statusMgr.setText(mgrPkg == null || mgrPkg.isEmpty()
                ? "未检测到" : mgrLabel(mgrPkg) + " ▾");
        statusMgr.setTextColor(mgrPkg == null || mgrPkg.isEmpty()
                ? 0xFFB23A3A : 0xFF2F7D32);
    }

    private void showManagerPicker() {
        if (running) {
            toast("链路运行中，结束后再切换管理器");
            return;
        }
        if (managers.isEmpty()) {
            toast("没检测到已安装的 KSU 系管理器");
            detectManagers();
            return;
        }
        final String[] labels = new String[managers.size()];
        int checked = 0;
        for (int i = 0; i < managers.size(); i++) {
            labels[i] = mgrLabel(managers.get(i));
            if (managers.get(i).equals(mgrPkg)) checked = i;
        }
        new AlertDialog.Builder(this)
                .setTitle("选择管理器")
                .setSingleChoiceItems(labels, checked,
                        new DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(DialogInterface d, int which) {
                                mgrPkg = managers.get(which);
                                getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                                        .edit().putString(PREF_MANAGER, mgrPkg).apply();
                                updateMgrUi();
                                updateChainUi();
                                d.dismiss();
                                toast("已选择 " + mgrLabel(mgrPkg));
                            }
                        })
                .setNegativeButton("取消", null)
                .show();
    }

    private void parseManagerFromLine(String line) {
        String marker = null;
        int p = line.indexOf("late manager=");
        if (p >= 0) {
            marker = "late manager=";
        } else {
            p = line.indexOf("STEP=manager ");
            if (p >= 0) marker = "STEP=manager ";
        }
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
            toast("没有可用的 KSU/FinaSU 管理器");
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
        if (loaded) {
            if (suOk) {
                openManager();
            } else {
                toast("KernelSU 已加载但 su 不可用，请重启后再试");
            }
            return;
        }
        startRoot();
    }

    private void setChainSelectorEnabled(boolean enabled) {
        if (chain143204 != null) chain143204.setEnabled(enabled);
        if (chain99235 != null) chain99235.setEnabled(enabled);
        if (chain99490 != null) chain99490.setEnabled(enabled);
        if (fast143204Check != null) fast143204Check.setEnabled(enabled);
    }

    private void startRoot() {
        if (running) return;
        if (loaded) {
            toast("当前 boot 已有 KernelSU 模块，切换链路需要重启");
            return;
        }
        activeChain = selectedChain;
        activeFast = fast143204 && CHAIN_143204.equals(activeChain);
        running = true;
        sawRoot = false;
        sawLate = false;
        sawFail = false;
        suNone = false;
        rootMs = -1;
        lateMs = -1;
        doneMs = -1;
        launchMs = -1;
        clickStartElapsed = SystemClock.elapsedRealtime();
        runButton.setEnabled(false);
        openManagerButton.setEnabled(false);
        setChainSelectorEnabled(false);
        statusView.setText("准备部署 " + activeChain + "…");
        elapsedView.setText("耗时: 0.00 s");
        setLogText("");
        openLogFile();
        appendLog("root · Shizuku shell · chain=" + activeChain);
        appendLog("kernel=" + kernel + " manager=" + mgrPkg);
        startTicker();

        deploy(activeChain, new DoneCb() {
            @Override
            public void onDone(int rc, String output, String error) {
                appendLog(output);
                if (error != null) appendLog("deploy 错误: " + error);
                if (output.contains("DEPLOY_OK")) {
                    appendLog("部署完成，开始运行 " + activeChain + " …");
                    runNative(activeChain);
                } else {
                    appendLog("部署失败");
                    statusView.setText("部署失败");
                    finishRun(false);
                }
            }
        });
    }

    private void deploy(final String chain, final DoneCb doneCb) {
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    File outside = getExternalFilesDir(null);
                    if (outside == null) throw new IOException("external files dir null");
                    boolean is99235 = CHAIN_99235.equals(chain);
                    boolean is99490 = CHAIN_99490.equals(chain);
                    boolean isFast = activeFast && CHAIN_143204.equals(chain);
                    File kit = new File(outside, isFast ? "kit143204fast"
                            : (is99490 ? "kit99490"
                            : (is99235 ? "kit99235" : "kit143204")));
                    if (!kit.exists() && !kit.mkdirs()) {
                        throw new IOException("cannot create " + kit);
                    }
                    String[] assets = isFast ? ASSETS_143204_FAST
                            : (is99490 ? ASSETS_99490
                            : (is99235 ? ASSETS_99235 : ASSETS_143204));
                    for (String name : assets) {
                        copyAsset(name, new File(kit, new File(name).getName()));
                    }
                    String kitPath = kit.getAbsolutePath();
                    String cmd;
                    if (isFast) {
                        cmd = "exec 2>&1\n"
                                + "KIT='" + kitPath + "'\n"
                                + "mkdir -p " + DIR_143204_FAST + " 2>&1 || exit 1\n"
                                + "cp -f \"$KIT/uar204_fast\" " + DIR_143204_FAST
                                + "/uar204_fast 2>&1 || exit 1\n"
                                + "cp -f \"$KIT/uar204_pd2505_61281.profile\" "
                                + DIR_143204_FAST + "/uar204_pd2505_61281.profile "
                                + "2>&1 || exit 1\n"
                                + "cp -f \"$KIT/run.sh\" " + DIR_143204_FAST
                                + "/run.sh 2>&1 || exit 1\n"
                                + "cp -f \"$KIT/uar_root_payload\" "
                                + "/data/local/tmp/uar_root_payload 2>&1 || exit 1\n"
                                + "chmod 755 " + DIR_143204_FAST + "/uar204_fast "
                                + DIR_143204_FAST + "/run.sh "
                                + "/data/local/tmp/uar_root_payload 2>&1 || exit 1\n"
                                + "sync 2>&1 || true\n"
                                + "echo DEPLOY_OK\n";
                    } else if (is99490) {
                        cmd = "exec 2>&1\n"
                                + "KIT='" + kitPath + "'\n"
                                + "mkdir -p " + DIR_99490 + " 2>&1 || exit 1\n"
                                + "cp -f \"$KIT/\"* " + DIR_99490
                                + "/ 2>&1 || exit 1\n"
                                + "chmod 755 " + DIR_99490 + "/p3pd2505 "
                                + DIR_99490 + "/run.sh 2>&1 || exit 1\n"
                                + "echo DEPLOY_OK\n";
                    } else if (is99235) {
                        cmd = "exec 2>&1\n"
                                + "KIT='" + kitPath + "'\n"
                                + "mkdir -p " + DIR_99235
                                + " /sdcard/Download/DSH-Go 2>&1 || exit 1\n"
                                + "cp -f \"$KIT\"/* " + DIR_99235
                                + "/ 2>&1 || exit 1\n"
                                + "chmod 755 " + DIR_99235 + "/cve99235 "
                                + DIR_99235 + "/exp_leak " + DIR_99235
                                + "/kopatch " + DIR_99235 + "/run.sh 2>&1 || exit 1\n"
                                + "echo DEPLOY_OK\n";
                    } else {
                        cmd = "exec 2>&1\n"
                                + "KIT='" + kitPath + "'\n"
                                + "mkdir -p " + DIR_143204 + " 2>&1 || exit 1\n"
                                + "cp -f \"$KIT/uar\" " + DIR_143204
                                + "/uar 2>&1 || exit 1\n"
                                + "cp -f \"$KIT/uar_profile.json\" " + DIR_143204
                                + "/uar_profile.json 2>&1 || exit 1\n"
                                + "cp -f \"$KIT/run.sh\" " + DIR_143204
                                + "/run.sh 2>&1 || exit 1\n"
                                + "cp -f \"$KIT/ksyms_raw.txt\" "
                                + "/data/local/tmp/ksyms_raw.txt 2>&1 || exit 1\n"
                                + "chmod 755 " + DIR_143204 + "/uar "
                                + DIR_143204 + "/run.sh 2>&1 || exit 1\n"
                                + "sync 2>&1 || true\n"
                                + "echo DEPLOY_OK\n";
                    }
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

    private void runNative(final String chain) {
        boolean hasMgr = mgrPkg != null && !mgrPkg.isEmpty();
        String cmd;
        if (CHAIN_143204.equals(chain) && activeFast) {
            cmd = "MGR='" + (hasMgr ? mgrPkg : "") + "' sh "
                    + DIR_143204_FAST + "/run.sh 2>&1";
        } else if (CHAIN_99235.equals(chain)) {
            cmd = "MGR='" + (hasMgr ? mgrPkg : "") + "' sh "
                    + DIR_99235 + "/run.sh 2>&1";
        } else if (CHAIN_99490.equals(chain)) {
            cmd = "MGR='" + (hasMgr ? mgrPkg : "") + "' sh "
                    + DIR_99490 + "/run.sh 2>&1";
        } else {
            // Match the verified app-143204 launcher exactly: direct ./uar
            // invocation, no UAR_MANAGER override, profile ca20ec73.
            cmd = "cd " + DIR_143204 + " && ./uar --profile uar_profile.json "
                    + "--late-load --cmd 'id; grep \"^kernelsu \" /proc/modules' 2>&1";
        }
        execCmd(cmd, new LineCb() {
            @Override
            public void onLine(String line) {
                appendLog(line);
                parseManagerFromLine(line);
                if (CHAIN_143204.equals(chain) && activeFast) {
                    if (line.contains("PWN_SUCCESS")) {
                        sawRoot = true;
                        if (rootMs < 0) rootMs = elapsedMs();
                        setStatus("UAR204 PWN_SUCCESS（" + fmt(rootMs) + "）");
                    }
                    if (line.contains("module_ready=1")) {
                        sawLate = true;
                        if (lateMs < 0) lateMs = elapsedMs();
                        setStatus("UAR204 manager Live（点击后 "
                                + fmt(lateMs) + "）");
                    }
                    if (line.contains("write failed") ||
                        line.contains("ptrace root payload injection failed") ||
                        line.contains("ksud staging failed") ||
                        line.contains("tracefs slide/cred leak failed") ||
                        line.contains("hooks_defend lock=")) {
                        if (line.contains("hooks_defend lock=") &&
                            line.contains("prepare=-1")) {
                            sawFail = true;
                        } else if (!line.contains("hooks_defend lock=")) {
                            sawFail = true;
                        }
                    }
                } else if (CHAIN_143204.equals(chain)) {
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
                } else if (CHAIN_99235.equals(chain)) {
                    if (line.contains("STEP=su_ok") ||
                        line.contains("STEP=already_loaded") ||
                        line.contains("ALREADY=1")) {
                        sawRoot = true;
                        if (rootMs < 0) rootMs = elapsedMs();
                        setStatus("99235 已拿到 su（" + fmt(rootMs) + "）");
                    }
                    if (line.contains("STEP=early_boot")) {
                        setStatus("99235 需要 uptime ≥180s，当前时间窗未到");
                    }
                    if (line.contains("STEP=module_listed")) {
                        setStatus("99235 模块已列出（" + fmt(elapsedMs()) + "）");
                    }
                    if (line.contains("STEP=ksud_install") ||
                        line.contains("STEP=ksu_stages")) {
                        setStatus("99235 KSU 收尾（" + fmt(elapsedMs()) + "）");
                    }
                    if (line.contains("RESULT=OK")) {
                        sawLate = true;
                        if (lateMs < 0) lateMs = elapsedMs();
                        setStatus("99235 RESULT=OK（点击后 " + fmt(lateMs) + "）");
                    }
                    if (line.contains("RESULT=FAIL")) {
                        sawFail = true;
                        setStatus("99235 失败：RESULT=FAIL（点击后 "
                                + fmt(elapsedMs()) + "）");
                    }
                    if (line.contains("SU=none") ||
                        line.contains("NOTE=module_live_no_su")) {
                        suNone = true;
                    }
                } else {
                    if (line.contains("chain S1")) {
                        setStatus("99490 S1（" + fmt(elapsedMs()) + "）");
                    }
                    if (line.contains("chain S23")) {
                        if (rootMs < 0) rootMs = elapsedMs();
                        setStatus("99490 S23/inproc finit（" + fmt(elapsedMs()) + "）");
                    }
                    if (line.contains("chain root_live_at")) {
                        if (rootMs < 0) rootMs = elapsedMs();
                    }
                    if (line.contains("chain S2")) {
                        if (rootMs < 0) rootMs = elapsedMs();
                        setStatus("99490 S2（" + fmt(rootMs) + "）");
                    }
                    if (line.contains("chain S3")) {
                        if (rootMs < 0) rootMs = elapsedMs();
                        setStatus("99490 S3/ksud late-load（"
                                + fmt(elapsedMs()) + "）");
                    }
                    if (line.contains("kernelsu_live=true")) {
                        sawLate = true;
                        if (lateMs < 0) lateMs = elapsedMs();
                        setStatus("99490 kernelsu Live（点击后 "
                                + fmt(lateMs) + "）");
                    }
                    if (line.contains("chain done kernelsu_live=false") ||
                        line.contains("failed") || line.contains("no hid record") ||
                        line.contains("abort")) {
                        sawFail = true;
                    }
                }
            }
        }, new DoneCb() {
            @Override
            public void onDone(int rc, String output, String error) {
                doneMs = elapsedMs();
                if (error != null) appendLog("native 错误: " + error);
                appendLog("native 退出码=" + rc + "，耗时=" + fmt(doneMs));
                boolean is99235 = CHAIN_99235.equals(chain);
                boolean is99490 = CHAIN_99490.equals(chain);
                boolean isFast = activeFast && CHAIN_143204.equals(chain);
                boolean success;
                if (isFast) {
                    success = rc == 0 && sawRoot && sawLate;
                } else if (is99490) {
                    success = rc == 0 && sawLate;
                } else if (is99235) {
                    success = sawLate && !suNone;
                } else {
                    success = sawRoot && sawLate;
                }
                if (isFast) {
                    if (success) {
                        setStatus("成功：143204 UAR204 fast + KSU Live");
                    } else if (sawRoot) {
                        setStatus("UAR204 已 root，但管理器未就绪");
                    } else if (sawFail) {
                        setStatus("失败：143204 UAR204 fast（详见日志）");
                    } else {
                        setStatus("未确认 143204 fast 成功");
                    }
                } else if (is99490) {
                    if (success) {
                        setStatus("成功：99490 kernelsu Live");
                    } else if (sawFail) {
                        setStatus("失败：99490 链中断（详见日志）");
                    } else {
                        setStatus("未确认 99490 成功");
                    }
                } else if (is99235) {
                    if (success) {
                        setStatus("成功：99235 RESULT=OK");
                    } else if (suNone) {
                        setStatus("99235 模块已加载但 su 不可用，需重启");
                    } else if (sawFail) {
                        setStatus("失败：99235 RESULT=FAIL");
                    } else {
                        setStatus("未确认 99235 成功");
                    }
                } else if (sawRoot && sawLate) {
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
                if (success && autoOpen && mgrPkg != null && !mgrPkg.isEmpty()) {
                    appendLog("等待 1.5s 让 KSU 稳定后打开管理器…");
                    setStatus("链完成，" + (SETTLE_MS / 1000.0) + "s 后打开管理器");
                    ui.postDelayed(new Runnable() {
                        @Override
                        public void run() {
                            openManager();
                            finishRun(success);
                            refresh();
                        }
                    }, SETTLE_MS);
                } else {
                    finishRun(success);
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
            if (activeFast) {
                setStatus("完成：143204 UAR204 fast " + fmt(lateMs)
                        + "，管理器启动 " + fmt(launchMs));
            } else if (CHAIN_99235.equals(activeChain)) {
                setStatus("完成：99235 RESULT=OK " + fmt(lateMs)
                        + "，管理器启动 " + fmt(launchMs));
            } else if (CHAIN_99490.equals(activeChain)) {
                setStatus("完成：99490 kernelsu Live " + fmt(lateMs)
                        + "，管理器启动 " + fmt(launchMs));
            } else {
                setStatus("完成：KSU Live " + fmt(lateMs)
                        + "，管理器启动 " + fmt(launchMs));
            }
        }
        runButton.setEnabled(true);
        openManagerButton.setEnabled(success || loaded);
        setChainSelectorEnabled(true);
        final File archived = archiveFile;
        appendLog(archived != null ? "日志归档: " + archived.getAbsolutePath()
                : "日志归档失败");
        closeLogFile();
        if (archived != null) exportLogToDownloads(archived);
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
        final String s;
        if (activeFast) {
            s = "PWN " + fmt(rootMs) + " | live " + fmt(lateMs)
                    + " | mgr " + fmt(launchMs) + " | native " + fmt(doneMs);
        } else if (CHAIN_99490.equals(activeChain)) {
            s = "S3 " + fmt(rootMs) + " | live " + fmt(lateMs)
                    + " | mgr " + fmt(launchMs) + " | script " + fmt(doneMs);
        } else if (CHAIN_99235.equals(activeChain)) {
            s = "su_ok " + fmt(rootMs) + " | RESULT " + fmt(lateMs)
                    + " | mgr " + fmt(launchMs) + " | script " + fmt(doneMs);
        } else {
            s = "ROOT " + fmt(rootMs) + " | KSU " + fmt(lateMs)
                    + " | mgr " + fmt(launchMs) + " | native " + fmt(doneMs);
        }
        ui.post(new Runnable() {
            @Override
            public void run() {
                elapsedView.setText("耗时: " + s);
            }
        });
    }

    private String timingSummary() {
        if (activeFast) {
            return "==== 耗时统计 ====\n"
                    + "点击 -> PWN_SUCCESS: " + fmt(rootMs) + "\n"
                    + "点击 -> manager ready: " + fmt(lateMs) + "\n"
                    + "点击 -> 管理器启动: " + fmt(launchMs) + "\n"
                    + "点击 -> native 结束: " + fmt(doneMs);
        }
        if (CHAIN_99490.equals(activeChain)) {
            return "==== 耗时统计 ====\n"
                    + "点击 -> 链 S2/S3: " + fmt(rootMs) + "\n"
                    + "点击 -> kernelsu Live: " + fmt(lateMs) + "\n"
                    + "点击 -> 管理器启动: " + fmt(launchMs) + "\n"
                    + "点击 -> 脚本结束: " + fmt(doneMs);
        }
        if (CHAIN_99235.equals(activeChain)) {
            return "==== 耗时统计 ====\n"
                    + "点击 -> su_ok: " + fmt(rootMs) + "\n"
                    + "点击 -> RESULT=OK: " + fmt(lateMs) + "\n"
                    + "点击 -> 管理器启动: " + fmt(launchMs) + "\n"
                    + "点击 -> 脚本结束: " + fmt(doneMs);
        }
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

    private File baseDir() {
        File dir = getExternalFilesDir(null);
        return dir == null ? getFilesDir() : dir;
    }

    private File logFile() {
        return new File(baseDir(), "last-run.txt");
    }

    private void openLogFile() {
        synchronized (logLock) {
            closeLogFileLocked();
            archiveFile = null;
            try {
                logOut = new FileOutputStream(logFile(), false);
            } catch (Throwable ignored) { }
            try {
                File dir = new File(baseDir(), "root-logs");
                if (!dir.exists()) dir.mkdirs();
                String stamp = new SimpleDateFormat("yyyyMMdd-HHmmss-SSS", Locale.US)
                        .format(new Date());
                archiveFile = new File(dir, stamp + "-" + activeChain + ".log");
                archiveOut = new FileOutputStream(archiveFile, false);
            } catch (Throwable t) {
                archiveOut = null;
                archiveFile = null;
            }
            writeLogFileLocked("# boot=" + readBootId() + " kernel=" + kernel + "\n");
            if (archiveFile != null) {
                writeLogFileLocked("# archive=" + archiveFile.getAbsolutePath() + "\n");
            }
        }
    }

    private void writeLogFile(String s) {
        synchronized (logLock) {
            writeLogFileLocked(s);
        }
    }

    private void writeLogFileLocked(String s) {
        byte[] b = s.getBytes(StandardCharsets.UTF_8);
        if (logOut != null) {
            try {
                logOut.write(b);
                logOut.flush();
            } catch (Throwable ignored) { }
        }
        if (archiveOut != null) {
            try {
                archiveOut.write(b);
                archiveOut.flush();
            } catch (Throwable ignored) { }
        }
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
        if (archiveOut != null) {
            try { archiveOut.close(); } catch (Throwable ignored) { }
            archiveOut = null;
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

    private void clearLog() {
        if (running) {
            toast("运行中不能清空日志");
            return;
        }
        closeLogFile();
        setLogText("");
        try {
            FileOutputStream out = new FileOutputStream(logFile(), false);
            out.close();
        } catch (Throwable ignored) { }
        toast("已清空当前日志（历史归档保留）");
    }

    private void exportLogToDownloads(final File src) {
        if (src == null || !src.exists()) return;
        new Thread(new Runnable() {
            @Override
            public void run() {
                String path = src.getAbsolutePath();
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    try {
                        ContentResolver cr = getContentResolver();
                        ContentValues values = new ContentValues();
                        values.put(MediaStore.Downloads.DISPLAY_NAME, src.getName());
                        values.put(MediaStore.Downloads.MIME_TYPE, "text/plain");
                        values.put(MediaStore.Downloads.RELATIVE_PATH,
                                "Download/DSH-Go/root-logs");
                        values.put(MediaStore.Downloads.IS_PENDING, 1);
                        Uri uri = cr.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
                        if (uri != null) {
                            try (InputStream in = new FileInputStream(src);
                                 OutputStream out = cr.openOutputStream(uri)) {
                                if (out != null) {
                                    byte[] buf = new byte[8192];
                                    int n;
                                    while ((n = in.read(buf)) > 0) {
                                        out.write(buf, 0, n);
                                    }
                                    out.flush();
                                }
                            }
                            ContentValues done = new ContentValues();
                            done.put(MediaStore.Downloads.IS_PENDING, 0);
                            cr.update(uri, done, null, null);
                            path = "/sdcard/Download/DSH-Go/root-logs/"
                                    + src.getName();
                        }
                    } catch (Throwable ignored) { }
                }
                final String finalPath = path;
                ui.post(new Runnable() {
                    @Override
                    public void run() {
                        toast("日志已保存: " + finalPath);
                    }
                });
            }
        }).start();
    }

    private void toast(String s) {
        Toast.makeText(this, s, Toast.LENGTH_SHORT).show();
    }
}
