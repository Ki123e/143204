package com.cve143466.pd2505;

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
            {"内核利用", "CVE-2026-143466（AwesomeHyper）", "GPL-2.0",
                    "本 App 的 143466 提权 harness、profile 与端局来源",
                    "https://github.com/AwesomeHyper/CVE-2026-143466"},
            {"内核利用", "CVE-2026-143204（AwesomeHyper / V4bel UAR）", "MPL-2.0",
                    "143466 复用其 ptrace 注入、hkd_probe、FinaSU late-load 端局",
                    "https://github.com/AwesomeHyper/CVE-2026-143204"},
            {"内核利用", "V4bel/UAR", "研究参考",
                    "Use-After-Rebirth 漏洞家族与页面回收思路",
                    "https://github.com/V4bel/UAR"},
            {"Root 框架", "FinaSU（LyraVoid）", "GPL-3.0",
                    "本 App 要求安装的管理器（me.yuki.fina），提供 libksud 与内核模块",
                    "https://github.com/LyraVoid/FinaSU"},
            {"运行时", "Shizuku（RikkaApps）", "Apache-2.0",
                    "App 通过 Shizuku 以 shell uid 2000 部署并执行 143466 链",
                    "https://github.com/RikkaApps/Shizuku"},
            {"工具链", "Android Open Source Project", "Apache-2.0",
                    "aapt2 / d8 / apksigner 与 Android SDK",
                    "https://source.android.com/"},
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
                + "· 143466 harness 基于 AwesomeHyper/CVE-2026-143466（GPL-2.0）；\n"
                + "· 143204 端局组件与 FinaSU 相关代码遵循各自 GPL/上游许可证；\n"
                + "· 本 App 自身界面与包装脚本按 GPL-2.0 提供。\n\n"
                + "本项目仅用于自有设备的安全研究，不提供任何担保。",
                11, 0xFF8A849C, false);
        note.setPadding(dp(4), dp(20), dp(4), 0);
        note.setLineSpacing(dp(2), 1f);
        root.addView(note);

        setContentView(scroll);
    }
}
