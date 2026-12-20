#!/usr/bin/env bash
# Build the Shizuku-enabled "root" APK for CVE-2026-143204.
# It deploys the verified shell-domain uar binary and runs it via Shizuku.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HERE/out"

SDK="${SDK:-/opt/android-sdk}"
BT="${BT:-$SDK/build-tools/37.0.0}"
ANDROID_JAR="${ANDROID_JAR:-$SDK/platforms/android-37.0/android.jar}"
JAVA_HOME_17="${JAVA_HOME_17:-/usr/lib/jvm/java-17-openjdk-arm64}"
JAVAC="${JAVAC:-$JAVA_HOME_17/bin/javac}"
JAVA="${JAVA:-$JAVA_HOME_17/bin/java}"
if [[ -z "${AAPT2:-}" ]]; then
    if [[ "$(uname -m)" == "aarch64" ]]; then
        AAPT2="$HERE/../app/qemu-aapt2.sh"
    else
        AAPT2="$BT/aapt2"
    fi
fi
ZIPALIGN="${ZIPALIGN:-/usr/bin/zipalign}"
APKSIGNER_JAR="${APKSIGNER_JAR:-$BT/lib/apksigner.jar}"
D8_JAR="${D8_JAR:-$BT/lib/d8.jar}"
KEYSTORE="${KEYSTORE:-/root/.android/debug.keystore}"
KSPASS="${KSPASS:-android}"
KSPASS_KEY="${KSPASS_KEY:-android}"
KSALIAS="${KSALIAS:-androiddebugkey}"

UAR_BIN="${UAR_BIN:-/root/workspace/143204/out/root-shizuku/uar}"
PROFILE="${PROFILE:-/root/workspace/143204/out/root-shizuku/uar_profile.json}"
KSYMS="${KSYMS:-/root/workspace/143204/out/root-shizuku/ksyms_raw.txt}"

for f in "$UAR_BIN" "$PROFILE" "$KSYMS" "$HERE/run.sh"; do
    [[ -f "$f" ]] || { echo "missing file: $f" >&2; exit 1; }
done
[[ -f "$ANDROID_JAR" ]] || { echo "missing android.jar: $ANDROID_JAR" >&2; exit 1; }
[[ -x "$JAVAC" && -x "$JAVA" ]] || { echo "missing Java 17" >&2; exit 1; }
[[ -f "$APKSIGNER_JAR" && -f "$D8_JAR" ]] || { echo "missing build-tools jars" >&2; exit 1; }

rm -rf "$OUT"
mkdir -p "$OUT/classes" "$OUT/dex" "$OUT/res" \
    "$OUT/assets/chain143204" "$OUT/assets/chain99235" "$OUT/assets/chain99490" \
    "$OUT/assets/chain143204fast"

cp "$UAR_BIN" "$OUT/assets/chain143204/uar"
cp "$PROFILE" "$OUT/assets/chain143204/uar_profile.json"
cp "$KSYMS" "$OUT/assets/chain143204/ksyms_raw.txt"
cp "$HERE/run.sh" "$OUT/assets/chain143204/run.sh"
cp "$HERE/assets-99235/"* "$OUT/assets/chain99235/"
cp "$HERE/assets-99490/"* "$OUT/assets/chain99490/"
cp "$HERE/assets-143204fast/"* "$OUT/assets/chain143204fast/"
chmod 755 "$OUT/assets/chain143204/uar" "$OUT/assets/chain143204/run.sh" \
    "$OUT/assets/chain99235/run.sh" "$OUT/assets/chain99235/cve99235" \
    "$OUT/assets/chain99235/exp_leak" "$OUT/assets/chain99235/kopatch" \
    "$OUT/assets/chain99490/run.sh" "$OUT/assets/chain99490/p3pd2505" \
    "$OUT/assets/chain143204fast/uar204_fast" \
    "$OUT/assets/chain143204fast/uar_root_payload" \
    "$OUT/assets/chain143204fast/run.sh"

echo "[1] aapt2 compile/link"
"$AAPT2" compile --dir "$HERE/res" -o "$OUT/res.zip"
"$AAPT2" link -o "$OUT/base.apk" \
    --manifest "$HERE/AndroidManifest.xml" \
    -I "$ANDROID_JAR" \
    -A "$OUT/assets" \
    --min-sdk-version 24 --target-sdk-version 29 \
    "$OUT/res.zip"

echo "[2] javac"
"$JAVAC" -source 8 -target 8 -encoding UTF-8 -nowarn \
    -bootclasspath "$ANDROID_JAR" \
    -cp "$HERE/libs/api.jar:$HERE/libs/provider.jar:$HERE/libs/aidl.jar:$HERE/libs/shared.jar" \
    -d "$OUT/classes" $(find "$HERE/src" -name '*.java')

echo "[3] d8"
"$JAVA" -cp "$D8_JAR" com.android.tools.r8.D8 \
    --lib "$ANDROID_JAR" --min-api 24 \
    --output "$OUT/dex" \
    "$HERE/libs/api.jar" "$HERE/libs/provider.jar" \
    "$HERE/libs/aidl.jar" "$HERE/libs/shared.jar" \
    $(find "$OUT/classes" -name '*.class')

echo "[4] package"
cp "$OUT/base.apk" "$OUT/app.apk"
python3 - "$OUT" <<'PY'
import os, sys, zipfile
out = sys.argv[1]
with zipfile.ZipFile(os.path.join(out, "app.apk"), "a", zipfile.ZIP_DEFLATED) as z:
    z.write(os.path.join(out, "dex", "classes.dex"), "classes.dex")
print("entries", len(zipfile.ZipFile(os.path.join(out, "app.apk")).namelist()))
PY

echo "[5] align + sign"
"$ZIPALIGN" -f 4 "$OUT/app.apk" "$OUT/aligned.apk"
if [[ ! -f "$KEYSTORE" ]]; then
    "$JAVA_HOME_17/bin/keytool" -genkeypair \
        -keystore "$KEYSTORE" -storepass "$KSPASS" -keypass "$KSPASS_KEY" \
        -alias "$KSALIAS" -keyalg RSA -keysize 2048 -validity 10000 \
        -dname "CN=root, O=local, C=CN" >/dev/null 2>&1
fi
"$JAVA" -jar "$APKSIGNER_JAR" sign \
    --ks "$KEYSTORE" --ks-pass "pass:$KSPASS" \
    --key-pass "pass:$KSPASS_KEY" --ks-key-alias "$KSALIAS" \
    --v1-signing-enabled true --v2-signing-enabled true \
    --v3-signing-enabled true \
    --out "$HERE/root.apk" "$OUT/aligned.apk"
"$JAVA" -jar "$APKSIGNER_JAR" verify --print-certs "$HERE/root.apk" | head -6
ls -lh "$HERE/root.apk"
