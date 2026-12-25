#!/usr/bin/env bash
# Builds out/tetherbypass.apk with nothing but the Android SDK command-line pieces and a JDK:
#   aapt2 compile/link -> javac (against android.jar) -> d8 -> zipalign -> apksigner
#
# Environment overrides (all optional):
#   ANDROID_SDK_ROOT / ANDROID_HOME   SDK location            (default ~/Library/Android/sdk, ~/Android/Sdk)
#   BUILD_TOOLS_VERSION               e.g. 36.0.0             (default: newest installed)
#   ANDROID_PLATFORM                  e.g. android-36         (default: newest installed)
#   TARGET_SDK                        targetSdkVersion        (default: API level of ANDROID_PLATFORM)
#   MIN_SDK                           minSdkVersion           (default 26)
#   VERSION_CODE / VERSION_NAME                               (default 2 / 1.1)
#   JAVA_HOME                         JDK 11+ (17 or 21 recommended)
#   TB_RELEASE_KEYSTORE               release PKCS12 path
#   TB_RELEASE_PASSWORD_FILE           file containing the release keystore password
set -euo pipefail
cd "$(dirname "$0")"

die() { echo "build.sh: $*" >&2; exit 1; }

case "$#:$*" in
  0:) MODE=debug ;;
  1:--release) MODE=release ;;
  *) die "usage: build.sh [--release]" ;;
esac
if [ "$MODE" = release ]; then
  KS="${TB_RELEASE_KEYSTORE:-.keystore/release.p12}"
  KS_PASS="${TB_RELEASE_PASSWORD_FILE:-$HOME/.config/tetherbypass/android-release.pass}"
  [ -f "$KS" ] || die "release keystore not found: $KS"
  [ -s "$KS_PASS" ] || die "release password file missing or empty: $KS_PASS"
  KS_ALIAS=tetherbypass-release
  APK=out/tetherbypass-release.apk
fi

# ---------------------------------------------------------------- locate the SDK
SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
if [ -z "$SDK" ]; then
  for c in "$HOME/Library/Android/sdk" "$HOME/Android/Sdk" /opt/android-sdk; do
    [ -d "$c/build-tools" ] && SDK="$c" && break
  done
fi
[ -n "$SDK" ] && [ -d "$SDK/build-tools" ] || die "Android SDK not found; set ANDROID_SDK_ROOT"

newest() { # newest() <dir> <grep -E pattern>: highest version-sorted entry name
  ls "$1" 2>/dev/null | grep -E "$2" | sort -t. -k1,1n -k2,2n -k3,3n | tail -1
}
BUILD_TOOLS_VERSION="${BUILD_TOOLS_VERSION:-$(newest "$SDK/build-tools" '^[0-9]+\.[0-9]+\.[0-9]+$')}"
[ -n "$BUILD_TOOLS_VERSION" ] || die "no build-tools installed under $SDK/build-tools"
BT="$SDK/build-tools/$BUILD_TOOLS_VERSION"
ANDROID_PLATFORM="${ANDROID_PLATFORM:-android-$(ls "$SDK/platforms" 2>/dev/null | sed -n 's/^android-\([0-9][0-9]*\)$/\1/p' | sort -n | tail -1)}"
ANDROID_JAR="$SDK/platforms/$ANDROID_PLATFORM/android.jar"
[ -f "$ANDROID_JAR" ] || die "missing $ANDROID_JAR (no platform installed?)"
for tool in aapt2 d8 zipalign apksigner; do
  [ -x "$BT/$tool" ] || die "missing $BT/$tool"
done

MIN_SDK="${MIN_SDK:-26}"
TARGET_SDK="${TARGET_SDK:-${ANDROID_PLATFORM#android-}}"
VERSION_CODE="${VERSION_CODE:-2}"
VERSION_NAME="${VERSION_NAME:-1.1}"

# ---------------------------------------------------------------- locate a JDK
if [ -z "${JAVA_HOME:-}" ] || [ ! -x "$JAVA_HOME/bin/javac" ]; then
  JAVA_HOME=""
  if command -v javac >/dev/null 2>&1 && javac -version >/dev/null 2>&1; then
    JAVA_HOME="$(java -XshowSettings:properties -version 2>&1 | sed -n 's/^ *java\.home = //p')"
  fi
  if [ -z "$JAVA_HOME" ]; then
    for c in "$(/usr/libexec/java_home 2>/dev/null || true)" \
             "/Applications/Android Studio.app/Contents/jbr/Contents/Home" \
             /opt/homebrew/opt/openjdk*/libexec/openjdk.jdk/Contents/Home \
             /usr/local/opt/openjdk*/libexec/openjdk.jdk/Contents/Home; do
      [ -n "$c" ] && [ -x "$c/bin/javac" ] && JAVA_HOME="$c" && break
    done
  fi
fi
[ -n "$JAVA_HOME" ] && [ -x "$JAVA_HOME/bin/javac" ] || die "no JDK found; set JAVA_HOME"
export JAVA_HOME
export PATH="$JAVA_HOME/bin:$PATH"

echo "SDK          $SDK"
echo "build-tools  $BUILD_TOOLS_VERSION"
echo "platform     $ANDROID_PLATFORM (minSdk $MIN_SDK, targetSdk $TARGET_SDK)"
echo "JDK          $("$JAVA_HOME/bin/javac" -version 2>&1) ($JAVA_HOME)"

# ---------------------------------------------------------------- build
BUILD=build/apk
rm -rf "$BUILD"
mkdir -p "$BUILD/gen" "$BUILD/classes" "$BUILD/dex" out

echo "== aapt2 compile"
"$BT/aapt2" compile --dir res -o "$BUILD/res.zip"

echo "== aapt2 link"
"$BT/aapt2" link -o "$BUILD/unaligned.apk" \
  -I "$ANDROID_JAR" \
  --manifest AndroidManifest.xml \
  --java "$BUILD/gen" \
  --min-sdk-version "$MIN_SDK" \
  --target-sdk-version "$TARGET_SDK" \
  --version-code "$VERSION_CODE" \
  --version-name "$VERSION_NAME" \
  "$BUILD/res.zip"

echo "== javac"
# Java 8 language level with android.jar as the boot class path: the one combination that needs
# neither the JDK's own class library nor a jlink-built system image. android.jar has no
# LambdaMetafactory, so javac needs the stubs shipped with build-tools to compile lambdas
# (d8 then desugars or keeps them as appropriate).
LAMBDA_STUBS="$BT/core-lambda-stubs.jar"
[ -f "$LAMBDA_STUBS" ] || die "missing $LAMBDA_STUBS"
find src "$BUILD/gen" -name '*.java' > "$BUILD/sources.txt"
javac -source 8 -target 8 -encoding UTF-8 \
  -bootclasspath "$ANDROID_JAR" -classpath "$LAMBDA_STUBS" \
  -Xlint:all -Xlint:-options -Werror \
  -d "$BUILD/classes" @"$BUILD/sources.txt"

echo "== d8"
find "$BUILD/classes" -name '*.class' > "$BUILD/classes.txt"
"$BT/d8" --release --min-api "$MIN_SDK" --lib "$ANDROID_JAR" --output "$BUILD/dex" @"$BUILD/classes.txt"
(cd "$BUILD/dex" && zip -q -j ../unaligned.apk classes.dex)

echo "== zipalign"
"$BT/zipalign" -f -p 4 "$BUILD/unaligned.apk" "$BUILD/aligned.apk"

echo "== sign"
# A private debug key, created once and reused so that `adb install -r` keeps working.
# Key and password stay in .keystore/ (ignored by git) and are never echoed. PKCS12 uses one
# password for store and key, so apksigner only needs --ks-pass.
if [ "$MODE" = debug ]; then
  KS_DIR=.keystore
  KS="$KS_DIR/debug.jks"
  KS_PASS="$KS_DIR/debug.pass"
  KS_ALIAS=debug
  APK=out/tetherbypass.apk
  if [ ! -f "$KS" ] || [ ! -f "$KS_PASS" ]; then
    (
      umask 077
      mkdir -p "$KS_DIR"
      rm -f "$KS" "$KS_PASS"
      LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 32 > "$KS_PASS" || true
      [ -s "$KS_PASS" ] || die "could not generate a keystore password"
      keytool -genkeypair -keystore "$KS" -storetype PKCS12 \
        -storepass:file "$KS_PASS" -keypass:file "$KS_PASS" \
        -alias debug -keyalg RSA -keysize 2048 -validity 10950 \
        -dname "CN=tetherbypass debug, O=local" >/dev/null 2>&1
    )
    [ -f "$KS" ] || die "keytool failed to create $KS"
    echo "created debug keystore $KS"
  fi
fi
"$BT/apksigner" sign --ks "$KS" --ks-key-alias "$KS_ALIAS" \
  --ks-pass "file:$KS_PASS" \
  --out "$APK" "$BUILD/aligned.apk"
rm -f "$APK.idsig"
"$BT/apksigner" verify "$APK"

echo "== done: $(pwd)/$APK ($(wc -c < "$APK" | tr -d ' ') bytes)"
