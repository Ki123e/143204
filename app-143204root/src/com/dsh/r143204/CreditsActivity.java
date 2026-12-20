package com.dsh.r143204;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

/**
 * 开源与致谢：列出本适配用到的开源项目与参考研究，点任意一项直达原项目页面。
 */
public class CreditsActivity extends Activity {

    private static final String[][] ITEMS = {
            /* 分组, 名称, 许可证, 说明, 链接 */
            {"内核利用与守卫", "CVE-2026-143204（AwesomeHyper / V4bel UAR）", "MPL-2.0",
                    "TCP OOO-queue UAF（Use-After-Rebirth）shell 域全链：KASLR/cred 泄漏 → sock_ofree 写 → FinaSU late-load",
                    "https://github.com/AwesomeHyper/CVE-2026-143204"},
            {"内核利用与守卫", "CVE-2026-99491-FANXIAOCHAO", "GPL-2.0",
                    "exp_leak（只泄漏 slide）与 kopatch（按 slide 打 ko）的源码基线",
                    "https://github.com/woshigenm/CVE-2026-99491-FANXIAOCHAO"},
            {"内核利用与守卫", "vivo X100s temproot（YOUIMARK）", "MIT（脚本/文档）",
                    "hooks_defend 的 unlocked 一次性锁解法：清 attr+0x20 再走 sysfs 放行",
                    "https://github.com/YOUIMARK/cve-2026-98260-vivo-x100s-temproot"},

            {"Root 框架", "KernelSU（tiann）", "GPL-3.0",
                    "LKM / ksud / su 的原始实现，本机模块与 su 行为的上游",
                    "https://github.com/tiann/KernelSU"},
            {"Root 框架", "SukiSU Ultra / SukiSU Nova", "GPL-3.0",
                    "本机使用的管理器（com.sukisu.nova）与其内嵌 android16-6.12 模块",
                    "https://github.com/SukiSU-Ultra/SukiSU-Ultra"},
            {"Root 框架", "KernelSU-Next（rifsxd）", "GPL-3.0",
                    "管理器变体；App 的模块体积→syms 对照表覆盖了它的模块",
                    "https://github.com/rifsxd/KernelSU-Next"},
            {"Root 框架", "FinaSU（LyraVoid）", "GPL-3.0",
                    "本机可选管理器之一（me.yuki.fina），同样用 extract-binary 取模块",
                    "https://github.com/LyraVoid/FinaSU"},
            {"Root 框架", "ReSukiSU（JoinChang）", "GPL-3.0",
                    "本机可选管理器之一（com.resukisu.resukisu）",
                    "https://github.com/JoinChang/ReSukiSU"},

            {"运行时与工具链", "Shizuku（RikkaApps）", "Apache-2.0",
                    "App 通过它以 shell（uid 2000）身份执行整条提权链",
                    "https://github.com/RikkaApps/Shizuku"},
            {"运行时与工具链", "vmlinux-to-elf（marin-m）", "开源工具",
                    "从 boot.img 重建 vmlinux 与符号表，用于生成 143204 profile",
                    "https://github.com/marin-m/vmlinux-to-elf"},
            {"运行时与工具链", "Android Open Source Project / NDK", "Apache-2.0",
                    "构建工具链：aapt2 / d8 / apksigner 与 clang/LLVM（NDK）",
                    "https://source.android.com/"},

            {"研究参考", "pd2454-kernelsu-runner（kailashrs）", "未标注",
                    "vivo 守卫拆除方法论：.bss 定位 / pre_handler / 模块通知链",
                    "https://github.com/kailashrs/pd2454-kernelsu-runner"},
            {"研究参考", "KSuRoot（hmascs）", "Apache-2.0",
                    "蓝厂 vr.ko 反 root 机制与 6.12 相关偏移的交叉核对",
                    "https://github.com/hmascs/KSuRoot"},
            {"研究参考", "uhidroot（aapplle）", "GPL-2.0",
                    "uhid 喷射、几何对齐自检与开机沉降闸门的参考实现",
                    "https://github.com/aapplle/uhidroot"},
    };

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

    private View item(final String name, final String license,
                      String desc, final String url) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.WHITE);
        bg.setCornerRadius(dp(12));
        box.setBackground(bg);
        box.setPadding(dp(14), dp(12), dp(14), dp(12));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(8);
        box.setLayoutParams(lp);

        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.HORIZONTAL);
        TextView n = text(name, 15, 0xFF1F1B2E, true);
        LinearLayout.LayoutParams nlp = new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        n.setLayoutParams(nlp);
        TextView lic = text(license, 11, 0xFF8A849C, false);
        head.addView(n);
        head.addView(lic);
        box.addView(head);

        TextView d = text(desc, 12, 0xFF555066, false);
        d.setPadding(0, dp(4), 0, dp(4));
        box.addView(d);

        TextView u = text(url, 11, 0xFF4A6FE3, false);
        box.addView(u);

        box.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { open(url); }
        });
        return box;
    }

    private void open(String url) {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (Throwable t) {
            Toast.makeText(this, "没有可用浏览器：" + url, Toast.LENGTH_LONG).show();
        }
    }

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);

        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(0xFFF5F3FA);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(18), dp(26), dp(18), dp(30));
        scroll.addView(root);

        root.addView(text("开源与致谢", 22, 0xFF1F1B2E, true));
        TextView sub = text("本适配站在这些公开项目与研究的肩上。点任意一项，直接用浏览器打开原项目页面。",
                12, 0xFF7A7490, false);
        sub.setPadding(0, dp(6), 0, dp(2));
        root.addView(sub);

        String last = "";
        for (String[] it : ITEMS) {
            if (!it[0].equals(last)) {
                TextView h = text(it[0], 13, 0xFF6C4FD8, true);
                h.setPadding(dp(4), dp(16), 0, dp(2));
                root.addView(h);
                last = it[0];
            }
            root.addView(item(it[1], it[2], it[3], it[4]));
        }

        TextView note = text("许可证说明：\n"
                + "· 内置的 exp_leak / kopatch 衍生自 GPL-2.0 项目，再分发需保留出处与许可证；\n"
                + "· KernelSU / SukiSU 内核模块与 ksud 为 GPL-3.0；\n"
                + "· 143204 链基于 AwesomeHyper/CVE-2026-143204 移植与 V4bel UAR 研究；\n"
                + "· 本 App 自身的收尾脚本与界面代码按 GPL-2.0 提供，需源码可向作者索取。\n\n"
                + "本项目仅用于自有设备的安全研究，不提供任何担保。",
                11, 0xFF8A849C, false);
        note.setPadding(dp(4), dp(20), dp(4), 0);
        note.setLineSpacing(dp(2), 1f);
        root.addView(note);

        setContentView(scroll);
    }
}
