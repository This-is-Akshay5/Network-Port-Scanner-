#!/usr/bin/env bash
# Build NPS: compile, run the test suite and produce the executable shaded JAR.
set -euo pipefail

cd "$(dirname "$0")/.."

VERSION="$(sed -n 's:.*<version>\([^<]*\)</version>.*:\1:p' pom.xml | head -1)"
if [ -z "$VERSION" ]; then
    echo "error: cannot read the project version from pom.xml" >&2
    exit 1
fi
JAR="target/NPS-Network-Port-Scanner-$VERSION.jar"

MVN="${MVN:-mvn}"
if ! command -v "$MVN" >/dev/null 2>&1; then
    if [ -x "$HOME/.local/tools/apache-maven-3.9.9/bin/mvn" ]; then
        MVN="$HOME/.local/tools/apache-maven-3.9.9/bin/mvn"
    else
        echo "error: Maven not found; install Maven 3.9+ or set MVN" >&2
        exit 1
    fi
fi

echo "==> mvn -B clean package"
"$MVN" -B clean package "$@"

if [ ! -f "$JAR" ]; then
    echo "error: expected $JAR was not produced" >&2
    exit 1
fi

echo
echo "Built $JAR"
echo "Run it with: java -jar $JAR --help"
