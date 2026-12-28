#!/usr/bin/env bash
# Build the signed Android APK from android/ + the web app.
#
# Required tools (override with env vars):
#   AAPT2          aapt2 binary (aarch64 or host)        default: aapt2 on PATH
#   ANDROID_JAR    Android platform android.jar          default: $ANDROID_HOME/platforms/android-34/android.jar
#   D8_JAR         Android d8.jar (build-tools lib)      default: $ANDROID_BUILD_TOOLS/lib/d8.jar
#   APKSIGNER_JAR  apksigner.jar                         default: $ANDROID_BUILD_TOOLS/lib/apksigner.jar
#   JAVA           java binary (JDK 17+)                 default: java
#
# The release keystore is generated on first use at android/release.keystore
# and is gitignored. Keep it to sign future updates of the same app.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
VERSION_NAME=${VERSION_NAME:-1.1.0}
VERSION_CODE=${VERSION_CODE:-2}
OUT_DIR=${OUT_DIR:-$ROOT/dist}
BUILD="$ROOT/build/android"

AAPT2=${AAPT2:-aapt2}
ANDROID_JAR=${ANDROID_JAR:-${ANDROID_HOME:-/usr/lib/android-sdk}/platforms/android-34/android.jar}
D8_JAR=${D8_JAR:-${ANDROID_BUILD_TOOLS:-/usr/lib/android-sdk/build-tools/debian}/lib/d8.jar}
APKSIGNER_JAR=${APKSIGNER_JAR:-${ANDROID_BUILD_TOOLS:-/usr/lib/android-sdk/build-tools/debian}/lib/apksigner.jar}
JAVA=${JAVA:-java}
JAVAC=${JAVAC:-javac}
KEYSTORE=${KEYSTORE:-$ROOT/android/release.keystore}
KS_PASS=${KS_PASS:-reaworkbench}
KEY_ALIAS=${KEY_ALIAS:-rea-workbench}

for f in "$ANDROID_JAR" "$D8_JAR" "$APKSIGNER_JAR"; do
  [ -f "$f" ] || { echo "missing required file: $f" >&2; exit 1; }
done

rm -rf "$BUILD"
mkdir -p "$BUILD/assets" "$BUILD/gen" "$BUILD/classes" "$BUILD/dex" "$OUT_DIR"

echo "→ staging web assets"
cp "$ROOT/index.html" "$ROOT/styles.css" "$BUILD/assets/"
cp -R "$ROOT/src" "$BUILD/assets/src"
cp -R "$ROOT/assets" "$BUILD/assets/assets"

echo "→ aapt2 compile + link"
"$AAPT2" compile --dir "$ROOT/android/res" -o "$BUILD/res.zip"
"$AAPT2" link \
  -o "$BUILD/app-unsigned.apk" \
  -I "$ANDROID_JAR" \
  --manifest "$ROOT/android/AndroidManifest.xml" \
  --java "$BUILD/gen" \
  -A "$BUILD/assets" \
  --min-sdk-version 24 --target-sdk-version 34 \
  --version-code "$VERSION_CODE" --version-name "$VERSION_NAME" \
  --auto-add-overlay \
  "$BUILD/res.zip"

echo "→ javac + d8"
find "$ROOT/android/src" "$BUILD/gen" -name '*.java' > "$BUILD/sources.txt"
SOURCES=()
while IFS= read -r f; do SOURCES+=("$f"); done < "$BUILD/sources.txt"
"$JAVAC" -source 8 -target 8 -Xlint:-options -bootclasspath "$ANDROID_JAR" -classpath "$ANDROID_JAR" -d "$BUILD/classes" "${SOURCES[@]}"
(cd "$BUILD/classes" && jar cf "$BUILD/classes.jar" .)
"$JAVA" -cp "$D8_JAR" com.android.tools.r8.D8 --release --lib "$ANDROID_JAR" --min-api 24 --output "$BUILD/dex" "$BUILD/classes.jar"

echo "→ package classes.dex"
(cd "$BUILD/dex" && zip -q -j "$BUILD/app-unsigned.apk" classes.dex)
python3 "$ROOT/scripts/zipalign.py" "$BUILD/app-unsigned.apk" "$BUILD/app-aligned.apk"

if [ ! -f "$KEYSTORE" ]; then
  echo "→ generating release keystore at android/release.keystore (gitignored)"
  keytool -genkeypair -v -keystore "$KEYSTORE" -alias "$KEY_ALIAS" \
    -keyalg RSA -keysize 2048 -validity 10000 \
    -storepass "$KS_PASS" -keypass "$KS_PASS" \
    -dname "CN=REA Workbench, OU=dedeboy, O=REA Workbench, L=, ST=, C=US" >/dev/null 2>&1
fi

APK="$OUT_DIR/REA-Workbench-${VERSION_NAME}-android.apk"
echo "→ apksigner sign"
"$JAVA" -jar "$APKSIGNER_JAR" sign \
  --ks "$KEYSTORE" --ks-key-alias "$KEY_ALIAS" \
  --ks-pass "pass:$KS_PASS" --key-pass "pass:$KS_PASS" \
  --out "$APK" "$BUILD/app-aligned.apk"
"$JAVA" -jar "$APKSIGNER_JAR" verify --verbose --print-certs "$APK" | head -12
echo "APK: $APK"
