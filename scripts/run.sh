#!/usr/bin/env bash
# Run NPS from the local build, building it first if the JAR is missing.
set -euo pipefail

cd "$(dirname "$0")/.."

VERSION="$(sed -n 's:.*<version>\([^<]*\)</version>.*:\1:p' pom.xml | head -1)"
JAR="target/NPS-Network-Port-Scanner-$VERSION.jar"
if [ ! -f "$JAR" ]; then
    ./scripts/build.sh -DskipTests
fi

exec java ${NPS_JAVA_OPTS:-} -jar "$JAR" "$@"
