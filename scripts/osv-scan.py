#!/usr/bin/env python3
"""Scan the packaged CycloneDX SBOM for known vulnerabilities with OSV.dev.

Usage:
    python3 scripts/osv-scan.py [SBOM_PATH]      (default: target/bom.json)

Exit codes:
    0  no known vulnerabilities
    1  at least one known vulnerability
    2  the scan could not run (missing SBOM, no packages, network failure)

The scan uses the public OSV.dev querybatch API with the Maven package URLs
recorded by the CycloneDX Maven plugin, so it examines exactly the dependencies
that the build declares. No account or API key is needed.
"""

import json
import sys
import urllib.error
import urllib.request

ENDPOINT = "https://api.osv.dev/v1/querybatch"
BATCH = 1000


def package_url(component):
    """Returns the component's purl, or one derived from its Maven coordinates."""
    purl = component.get("purl")
    if purl:
        return purl
    name = component.get("name")
    version = component.get("version")
    if not name or not version:
        return None
    group = component.get("group")
    namespace = group + "/" if group else ""
    return "pkg:maven/" + namespace + name + "@" + version


def query(purls):
    payload = json.dumps({"queries": [{"package": {"purl": purl}} for purl in purls]})
    request = urllib.request.Request(ENDPOINT, data=payload.encode("utf-8"),
                                     headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response).get("results", [])


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "target/bom.json"
    try:
        with open(path, encoding="utf-8") as handle:
            sbom = json.load(handle)
    except (OSError, ValueError) as error:
        print("error: cannot read SBOM " + path + ": " + str(error), file=sys.stderr)
        return 2
    if sbom.get("bomFormat") != "CycloneDX":
        print("error: " + path + " is not a CycloneDX SBOM", file=sys.stderr)
        return 2
    purls = []
    for component in sbom.get("components", []):
        purl = package_url(component)
        if purl:
            purls.append(purl)
    if not purls:
        print("error: the SBOM has no package components to query", file=sys.stderr)
        return 2

    findings = 0
    examined = 0
    print("OSV.dev querybatch; SBOM " + path + "; " + str(len(purls)) + " package(s)")
    for start in range(0, len(purls), BATCH):
        chunk = purls[start:start + BATCH]
        try:
            results = query(chunk)
        except (urllib.error.URLError, OSError, ValueError) as error:
            print("error: OSV.dev query failed: " + str(error), file=sys.stderr)
            return 2
        if len(results) != len(chunk):
            print("error: OSV.dev returned " + str(len(results)) + " results for "
                  + str(len(chunk)) + " queries", file=sys.stderr)
            return 2
        for purl, result in zip(chunk, results):
            examined += 1
            for vulnerability in result.get("vulns", []) or []:
                findings += 1
                summary = vulnerability.get("summary") or ""
                print(vulnerability.get("id", "unknown") + "  " + purl + "  " + summary.strip())
    print("examined: " + str(examined) + "; findings: " + str(findings))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
