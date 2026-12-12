#!/usr/bin/env bash
# Verify a packaged release: checksum, archive hygiene, extraction, rebuild and launchers.
set -euo pipefail

cd "$(dirname "$0")/.."

VERSION="$(sed -n 's:.*<version>\([^<]*\)</version>.*:\1:p' pom.xml | head -1)"
NAME="nps-$VERSION"
ARCHIVE="dist/$NAME.zip"
WORK="${TMPDIR:-/tmp}/nps-verify-$$"

if [ ! -f "$ARCHIVE" ]; then
    echo "error: $ARCHIVE not found; run ./scripts/package.sh first" >&2
    exit 1
fi

echo "==> checksum"
if command -v shasum >/dev/null 2>&1; then
    ( cd dist && shasum -a 256 -c "$NAME.zip.sha256" )
else
    ( cd dist && sha256sum -c "$NAME.zip.sha256" )
fi

echo "==> archive hygiene"
FORBIDDEN="$(unzip -Z1 "$ARCHIVE" | grep -E '(^|/)(target|\.git|\.freebuff|\.nps-test|reports|__MACOSX)/|\.db(-wal|-shm)?$|\.DS_Store$|\.class$' || true)"
if [ -n "$FORBIDDEN" ]; then
    echo "error: archive contains files that must not be shipped:" >&2
    echo "$FORBIDDEN" >&2
    exit 1
fi

echo "==> required members"
LISTING="$(unzip -Z1 "$ARCHIVE")"
for member in \
    "$NAME/pom.xml" "$NAME/README.md" "$NAME/LICENSE" "$NAME/CHANGELOG.md" \
    "$NAME/CONTRIBUTING.md" "$NAME/THIRD-PARTY-NOTICES.md" "$NAME/SECURITY.md" \
    "$NAME/bin/nps" "$NAME/bin/nps.cmd" \
    "$NAME/bin/NPS-Network-Port-Scanner-$VERSION.jar" "$NAME/sbom/bom.json" \
    "$NAME/.github/workflows/ci.yml" "$NAME/docs/USAGE.md" \
    "$NAME/docs/RESOURCE_LIFECYCLE.md" "$NAME/scripts/osv-scan.py" \
    "$NAME/src/test/java/com/nps/scanner/raw/TcpProbeTest.java" \
    "$NAME/src/test/java/com/nps/discovery/DiscoveryDeadlineTest.java" \
    "$NAME/src/test/java/com/nps/discovery/MulticastBudgetTest.java"; do
    if ! grep -qxF -- "$member" <<< "$LISTING"; then
        echo "error: archive is missing $member" >&2
        exit 1
    fi
done

echo "==> extracting to $WORK"
rm -rf "$WORK"
mkdir -p "$WORK"
unzip -q "$ARCHIVE" -d "$WORK"

echo "==> executable permissions"
for launcher in "$WORK/$NAME/bin/nps" "$WORK/$NAME"/scripts/*.sh; do
    if [ ! -x "$launcher" ]; then
        echo "error: $launcher is not executable after extraction" >&2
        exit 1
    fi
done
echo "   launchers and scripts keep their executable bit"

# Every CLI check below runs against a throwaway data directory: verification
# must never read, compare or modify the operator's real scan history.
export NPS_HOME="$WORK/nps-home"
mkdir -p "$NPS_HOME"

echo "==> rebuilding from the extracted source"
( cd "$WORK/$NAME" && mvn -B -q --no-transfer-progress package )
if [ ! -f "$WORK/$NAME/target/NPS-Network-Port-Scanner-$VERSION.jar" ]; then
    echo "error: extracted source did not produce the expected JAR" >&2
    exit 1
fi

echo "==> extracted JAR smoke test"
JAR="$WORK/$NAME/target/NPS-Network-Port-Scanner-$VERSION.jar"
java -jar "$JAR" --version | grep -q "$VERSION"
java -jar "$JAR" --help >/dev/null
if java -jar "$JAR" not-a-command >/dev/null 2>&1; then
    echo "error: an invalid command must exit non-zero" >&2
    exit 1
fi
set +e
java -jar "$JAR" compare --first 1 --second 2 --color never >/dev/null 2>&1
CODE=$?
java -jar "$JAR" scan --target 127.0.0.1 --ports 1,2 --max-probes 1 \
    --no-ping --color never >/dev/null 2>&1
BUDGET=$?
set -e
test "$CODE" -eq 2
test "$BUDGET" -eq 2
echo "   invalid usage exit $CODE, probe budget refusal exit $BUDGET"

echo "==> notices and documentation"
test -s "$WORK/$NAME/THIRD-PARTY-NOTICES.md"
test -s "$WORK/$NAME/SECURITY.md"
grep -q "Scan history and local data" "$WORK/$NAME/README.md"

echo "==> packaged launcher"
"$WORK/$NAME/bin/nps" --version
"$WORK/$NAME/bin/nps" --help >/dev/null
SPACED="$WORK/space dir/nps release"
mkdir -p "$SPACED"
cp -R "$WORK/$NAME/bin" "$SPACED/"
"$SPACED/bin/nps" --version
rm -rf "$WORK/space dir"
set +e
"$WORK/$NAME/bin/nps" compare --first 1 --second 2 --color never >/dev/null 2>&1
LAUNCHER_CODE=$?
set -e
test "$LAUNCHER_CODE" -eq 2
echo "==> packaged SBOM"
python3 -c "import json,sys; d=json.load(open(sys.argv[1])); assert d['bomFormat']=='CycloneDX'; print('SBOM components:', len(d.get('components', [])))" "$WORK/$NAME/sbom/bom.json"

echo "Release $VERSION verified (checksum, hygiene, extraction, full build and tests,"
echo "JAR, help, exit codes, paths with spaces, launcher, SBOM, notices and docs)."
rm -rf "$WORK"
