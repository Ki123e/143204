#!/bin/bash
# 143204 一键 root —— APK 构建
set -e
SD=${SD:-/opt/android-sdk}
BT=${BT:-$SD/build-tools/36.0.0}
AJ=${AJ:-$SD/platforms/android-37.0/android.jar}
JAVAC=${JAVAC:-/usr/lib/jvm/java-17-openjdk-arm64/bin/javac}
JAVA=${JAVA:-/usr/lib/jvm/java-17-openjdk-arm64/bin/java}
AAPT2=${AAPT2:-qemu-x86_64-static /opt/android-sdk/build-tools/36.0.0/aapt2}
ZIPALIGN=${ZIPALIGN:-/usr/bin/zipalign}
APKSIGNER_JAR=${APKSIGNER_JAR:-$BT/lib/apksigner.jar}
KS=${KS:-dsh-release.keystore}
KSPASS=${KSPASS:-dsh-oneroot-2026}

rm -rf out && mkdir -p out/classes out/dex

echo "[1] aapt2 link"
$AAPT2 link -o out/base.apk --manifest AndroidManifest.xml -I "$AJ" \
  --min-sdk-version 24 --target-sdk-version 29 -A assets

echo "[2] javac"
$JAVAC -source 8 -target 8 -nowarn -bootclasspath "$AJ" \
  -cp api.jar:provider.jar:aidl.jar:shared.jar -d out/classes $(find src -name '*.java')

echo "[3] d8"
$JAVA -cp "$BT/lib/d8.jar" com.android.tools.r8.D8 \
  --lib "$AJ" --min-api 24 --output out/dex \
  api.jar provider.jar aidl.jar shared.jar $(find out/classes -name '*.class')

echo "[4] package"
cd out && python3 - <<'PY'
import zipfile, shutil, os
shutil.copy("base.apk", "app.apk")
z = zipfile.ZipFile("app.apk", "a", zipfile.ZIP_DEFLATED)
z.write("dex/classes.dex", "classes.dex")
ld = "../libs/arm64-v8a"
if os.path.isdir(ld):
    for f in sorted(os.listdir(ld)):
        z.write(os.path.join(ld, f), "lib/arm64-v8a/" + f)
z.close()
print("entries", len(zipfile.ZipFile("app.apk").namelist()))
PY
cd ..

echo "[5] align + sign"
$ZIPALIGN -f 4 out/app.apk out/aligned.apk
if [ ! -f "$KS" ]; then
  KEYTOOL=${KEYTOOL:-/usr/lib/jvm/java-17-openjdk-arm64/bin/keytool}
  $KEYTOOL -genkeypair -v -keystore "$KS" -storepass "$KSPASS" -keypass "$KSPASS" \
    -alias dsh -keyalg RSA -keysize 3072 -validity 10000 \
    -dname "CN=143204 Dev, O=DSH, C=CN" >/dev/null 2>&1
fi
$JAVA -jar "$APKSIGNER_JAR" sign --ks "$KS" --ks-pass pass:"$KSPASS" --key-pass pass:"$KSPASS" \
  --out 143204root.apk out/aligned.apk
$JAVA -jar "$APKSIGNER_JAR" verify --print-certs 143204root.apk | head -3
ls -lh 143204root.apk
