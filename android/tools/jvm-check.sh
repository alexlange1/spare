#!/usr/bin/env bash
# Verify the agent without the Android SDK or Gradle (for machines where the SDK license is not accepted).
#
#   1. compiles the plain-Kotlin core (network.spare.agent.core) and runs its JUnit tests on the JVM;
#   2. if an android-all jar is given, type-checks every Android source against it.
#
# Usage: android/tools/jvm-check.sh <deps-dir> <out-dir> [android-all.jar]
#   <deps-dir> holds junit-4.13.2.jar and hamcrest-core-1.3.jar (Maven Central). android-all is
#   org.robolectric:android-all (Apache-2.0). It also contains hidden APIs, so step 2 is a type check
#   only; the real build is `./gradlew :app:assembleDebug` against the SDK's android.jar.
# Needs kotlinc (Kotlin 2.2+) and a JDK 17+ on PATH or under $JAVA_HOME.
set -euo pipefail

deps="${1:?deps dir}"
out="${2:?out dir}"
android_all="${3:-}"
here="$(cd "$(dirname "$0")/.." && pwd)"
src="$here/app/src"
java_bin="${JAVA_HOME:+$JAVA_HOME/bin/}java"
kotlin_home="$(dirname "$(dirname "$(readlink -f "$(command -v kotlinc)")")")"
stdlib="$(find "$kotlin_home" -name kotlin-stdlib.jar | head -n 1)"
junit="$deps/junit-4.13.2.jar:$deps/hamcrest-core-1.3.jar"

mkdir -p "$out"
core_sources=()
while IFS= read -r f; do core_sources+=("$f"); done < <(find "$src/main/kotlin/network/spare/agent/core" -name '*.kt')
test_sources=()
while IFS= read -r f; do test_sources+=("$f"); done < <(find "$src/test/kotlin" -name '*.kt')

echo "== compiling core (${#core_sources[@]} files)"
kotlinc -jvm-target 17 -Werror "${core_sources[@]}" -d "$out/core.jar"
echo "== compiling tests (${#test_sources[@]} files)"
kotlinc -jvm-target 17 -Werror -cp "$out/core.jar:$junit" "${test_sources[@]}" -d "$out/tests.jar"
classes=()
while IFS= read -r c; do classes+=("$c"); done < <(
  unzip -Z1 "$out/tests.jar" | grep -E 'Test\.class$' | sed -e 's/\.class$//' -e 's#/#.#g' | sort)
echo "== running ${#classes[@]} test classes"
"$java_bin" -cp "$out/core.jar:$out/tests.jar:$src/test/resources:$junit:$stdlib" \
  org.junit.runner.JUnitCore "${classes[@]}"

if [[ -n "$android_all" ]]; then
  all_sources=()
  while IFS= read -r f; do all_sources+=("$f"); done < <(find "$src/main/kotlin" -name '*.kt')
  echo "== type-checking ${#all_sources[@]} sources against $(basename "$android_all")"
  kotlinc -jvm-target 17 -Werror -cp "$android_all" "${all_sources[@]}" -d "$out/app.jar"
fi
echo "== ok"
