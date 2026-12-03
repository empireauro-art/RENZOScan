#!/bin/sh
# Lightweight Gradle launcher. Prefer the official wrapper when its JAR is present.
set -eu
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
JAR="$DIR/gradle/wrapper/gradle-wrapper.jar"
if [ -f "$JAR" ]; then
  exec java -classpath "$JAR" org.gradle.wrapper.GradleWrapperMain "$@"
fi

# Reuse an installed Gradle only when it matches the project's configured version.
if command -v gradle >/dev/null 2>&1; then
  INSTALLED_VERSION=$(gradle --version 2>/dev/null | awk '/^Gradle / { print $2; exit }')
  if [ "$INSTALLED_VERSION" = "8.7" ]; then
    exec gradle "$@"
  fi
fi

# The source archive intentionally works without a committed wrapper JAR.
G="$DIR/.gradle-dist/gradle-8.7"
ZIP="$DIR/.gradle-dist/gradle-8.7-bin.zip"
if [ ! -x "$G/bin/gradle" ]; then
  mkdir -p "$DIR/.gradle-dist"
  echo "Downloading the official Gradle 8.7 distribution ..." >&2
  curl -fsSL -o "$ZIP" https://services.gradle.org/distributions/gradle-8.7-bin.zip
  unzip -q -o "$ZIP" -d "$DIR/.gradle-dist"
fi
exec "$G/bin/gradle" "$@"
