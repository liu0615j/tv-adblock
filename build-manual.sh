#!/bin/bash
# Manual build (no Gradle daemon) for the sandbox / machines where the
# Gradle daemon cannot talk over loopback.
#
# Usage:
#   ANDROID_HOME=$HOME/android-sdk KOTLINC_HOME=$HOME/tools/kotlinc ./build-manual.sh
#
# Produces: build/manual/tv-adblock-debug.apk
# Requires: JDK 17, Android SDK (platform android-34, build-tools 34.0.0),
#           Kotlin compiler 1.9.x (KOTLINC_HOME/bin/kotlinc).
set -e
cd "$(dirname "$0")"

JAVA_HOME="${JAVA_HOME:-$HOME/tools/jdk-17.0.21.1+2}"
ANDROID_HOME="${ANDROID_HOME:-$HOME/android-sdk}"
KOTLINC_HOME="${KOTLINC_HOME:-$HOME/tools/kotlinc}"
BUILD_TOOLS="$ANDROID_HOME/build-tools/34.0.0"
PLATFORM_JAR="$ANDROID_HOME/platforms/android-34/android.jar"
OUT="build/manual"
GEN="$OUT/gen"
CLASSES="$OUT/classes"
DEX="$OUT/dex"

export JAVA_HOME
export PATH="$JAVA_HOME/bin:$PATH"

for f in "$PLATFORM_JAR" "$BUILD_TOOLS/aapt2" "$BUILD_TOOLS/d8" "$BUILD_TOOLS/zipalign" "$BUILD_TOOLS/apksigner" "$KOTLINC_HOME/bin/kotlinc"; do
  [ -e "$f" ] || { echo "MISSING: $f"; exit 1; }
done
KOTLIN_STDLIB="$KOTLINC_HOME/lib/kotlin-stdlib.jar"
[ -e "$KOTLIN_STDLIB" ] || { echo "MISSING kotlin-stdlib.jar"; exit 1; }

rm -rf "$OUT"
mkdir -p "$OUT" "$GEN" "$CLASSES" "$DEX"

echo "== 1. aapt2 compile resources =="
"$BUILD_TOOLS/aapt2" compile --dir app/src/main/res -o "$OUT/compiled-res.zip"

echo "== 2. aapt2 link (APK skeleton + R.java) =="
"$BUILD_TOOLS/aapt2" link -o "$OUT/app-unsigned.apk" \
  -I "$PLATFORM_JAR" \
  --manifest app/src/main/AndroidManifest.xml \
  --min-sdk-version 21 --target-sdk-version 34 \
  --version-code 1 --version-name 1.0 \
  --java "$GEN" --auto-add-overlay \
  "$OUT/compiled-res.zip"

echo "== 3. kotlinc sources =="
"$KOTLINC_HOME/bin/kotlinc" \
  -cp "$PLATFORM_JAR" \
  -d "$CLASSES" \
  $(find app/src/main/java -name '*.kt')

echo "== 4. javac R.java =="
"$JAVA_HOME/bin/javac" -cp "$PLATFORM_JAR:$KOTLIN_STDLIB:$CLASSES" \
  -d "$CLASSES" $(find "$GEN" -name 'R.java')

echo "== 5. d8 dex =="
# d8 does not accept a raw directory of .class files; jar them first.
"$JAVA_HOME/bin/jar" --create --file "$OUT/classes.jar" -C "$CLASSES" .
"$BUILD_TOOLS/d8" --output "$DEX" --lib "$PLATFORM_JAR" \
  "$OUT/classes.jar" "$KOTLIN_STDLIB"

echo "== 6. add classes.dex to APK =="
python3 - "$OUT/app-unsigned.apk" "$DEX/classes.dex" <<'PYEOF'
import sys, zipfile
apk, dex = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(apk, 'a', zipfile.ZIP_DEFLATED) as z:
    z.write(dex, 'classes.dex')
print('classes.dex added')
PYEOF

echo "== 7. zipalign =="
"$BUILD_TOOLS/zipalign" -f 4 "$OUT/app-unsigned.apk" "$OUT/app-aligned.apk"

echo "== 8. sign (debug keystore, created on first run) =="
KEYSTORE="$OUT/debug.keystore"
if [ ! -f "$KEYSTORE" ]; then
  "$JAVA_HOME/bin/keytool" -genkeypair -keystore "$KEYSTORE" \
    -storepass android -alias androiddebugkey -keypass android \
    -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=TV AdBlock Debug, OU=TV AdBlock, O=TV AdBlock" 2>/dev/null
fi
"$BUILD_TOOLS/apksigner" sign --ks "$KEYSTORE" \
  --ks-pass pass:android --key-pass pass:android \
  --out "$OUT/tv-adblock-debug.apk" "$OUT/app-aligned.apk"

echo "== 9. verify =="
"$BUILD_TOOLS/apksigner" verify --verbose "$OUT/tv-adblock-debug.apk"
"$BUILD_TOOLS/aapt2" dump badging "$OUT/tv-adblock-debug.apk" | head -n 5
ls -lh "$OUT/tv-adblock-debug.apk"
echo "BUILD OK: $OUT/tv-adblock-debug.apk"
