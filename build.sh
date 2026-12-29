#!/usr/bin/env bash
# Build tv-adblock v3.11 strong APK with the local JDK + Android SDK only.
# Signing key lives outside this folder; its password is read from a
# private file and never printed.
set -euo pipefail
cd "$(dirname "$0")"

JDK="$HOME/workspace/tools/jdk"
SDK="$HOME/workspace/tools/android-sdk"
BT="$SDK/build-tools/34.0.0"
ANDROID_JAR="$SDK/platforms/android-34/android.jar"
KEYSTORE="${TVADBLOCK_KEYSTORE:-$HOME/.tvadblock-signing/tvadblock-release.jks}"
PASS_FILE="${TVADBLOCK_KEYSTORE_PASS_FILE:-$HOME/.tvadblock-signing/keystore-password.txt}"
OUT="${TVADBLOCK_OUT:-$HOME/workspace/your_files/tv-adblock-v3.11-strong.apk}"
export PATH="$JDK/bin:$PATH"

rm -rf build/classes build/dex build/apk
mkdir -p build/classes build/dex build/apk

echo "== compile =="
"$JDK/bin/javac" -encoding UTF-8 -source 8 -target 8 \
  -bootclasspath "$ANDROID_JAR" -classpath "$ANDROID_JAR" \
  -d build/classes \
  src/com/liu/tvadblock/Blocklist.java \
  src/com/liu/tvadblock/DnsPacket.java \
  src/com/liu/tvadblock/IpPacket.java \
  src/com/liu/tvadblock/FirstFlight.java \
  src/com/liu/tvadblock/FullTunnel.java \
  src/com/liu/tvadblock/AdBlockVpnService.java \
  src/com/liu/tvadblock/MainActivity.java \
  src/com/liu/tvadblock/BootReceiver.java \
  src/com/liu/tvadblock/AutoStartPolicy.java \
  src/com/liu/tvadblock/WatchdogJobService.java \
  src/com/liu/tvadblock/GuardianService.java \
  src/com/liu/tvadblock/RevivalListenerService.java \
  src/com/liu/tvadblock/RevivalSync.java

echo "== dex =="
"$BT/d8" --release --lib "$ANDROID_JAR" --output build/dex \
  $(find build/classes -name '*.class')

echo "== package =="
"$BT/aapt2" compile --dir res -o build/apk/res.zip
"$BT/aapt2" link -o build/apk/unsigned.apk \
  -I "$ANDROID_JAR" --manifest AndroidManifest.xml build/apk/res.zip \
  --min-sdk-version 21 --target-sdk-version 34 \
  --version-code 16 --version-name 3.11
cd build/dex && zip -q ../apk/unsigned.apk classes.dex && cd ../..

echo "== align + sign =="
"$BT/zipalign" -f 4 build/apk/unsigned.apk build/apk/aligned.apk
"$BT/apksigner" sign \
  --ks "$KEYSTORE" --ks-key-alias tvadblock \
  --ks-pass "file:$PASS_FILE" --key-pass "file:$PASS_FILE" \
  --out "$OUT" build/apk/aligned.apk

echo "== verify =="
"$BT/apksigner" verify --print-certs "$OUT" | head -3
"$BT/aapt" dump badging "$OUT" | head -3
ls -l "$OUT"
sha256sum "$OUT"
