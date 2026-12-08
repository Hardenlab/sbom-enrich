"""Findings on Debian packages that a newer Debian release already fixed, recognised from Debian's own data.

An image may carry a package rebuilt from a newer Debian release (e.g. expat 2.11.0-2 from unstable on Debian 13).
Grype checks it against Debian 13's data, where the advisory has no fixed version, and reports it. Debian's
security tracker says in which version each release fixed it: when the installed version is at least that, the
finding doesn't apply, and this says so with the release and version as evidence.

Network access (the tracker's JSON, about 70 MB, cached with its ETag).
"""

import json
import os
import re
import urllib.error
import urllib.request

TRACKER = "https://security-tracker.debian.org/tracker/data/json"
USER_AGENT = "sbom-enrich (debian security tracker)"


def load_tracker(cache_dir: str | None) -> dict:
    path = os.path.join(cache_dir, "debian-tracker.json") if cache_dir else None
    etag_path = path + ".etag" if path else None
    headers = {"User-Agent": USER_AGENT}
    if path and os.path.exists(path) and os.path.exists(etag_path):
        with open(etag_path) as f:
            headers["If-None-Match"] = f.read().strip()
    try:
        with urllib.request.urlopen(urllib.request.Request(TRACKER, headers=headers), timeout=300) as r:
            data = r.read()
            if path:
                with open(path, "wb") as f:
                    f.write(data)
                with open(etag_path, "w") as f:
                    f.write(r.headers.get("ETag", ""))
            return json.loads(data)
    except urllib.error.HTTPError as e:
        if e.code == 304 and path:
            with open(path) as f:
                return json.load(f)
        raise


CODENAMES = {"11": "bullseye", "12": "bookworm", "13": "trixie", "14": "forky", "15": "duke"}


def fixed_elsewhere(grype: dict, tracker: dict) -> list[dict]:
    """Findings on deb packages rebuilt from a newer Debian release whose fix their version includes.

    Versions are compared as source versions (a binary package's own version can differ: login is
    1:4.16.0-2+really2.41.5-0+deb13u1 from util-linux 2.41.5-0+deb13u1). A package at the version the image's own
    release ships is never included: that release's verdict stands, even when a newer release fixed the issue at a
    lower version number (the fix may be a patch the older release doesn't carry)."""
    distro = grype.get("distro") or {}
    own_release = (
        CODENAMES.get(str(distro.get("version", "")).split(".")[0]) if distro.get("name") == "debian" else None
    )
    out = []
    for m in grype.get("matches", []):
        a, v = m["artifact"], m["vulnerability"]
        if a.get("type") != "deb" or (v.get("fix") or {}).get("state") == "fixed":
            continue
        upstream = next((u for u in a.get("upstreams") or [] if u.get("name")), {})
        source, version = upstream.get("name", a["name"]), upstream.get("version") or a["version"]
        cve = (
            v["id"]
            if v["id"].startswith("CVE-")
            else next((r["id"] for r in m.get("relatedVulnerabilities") or [] if r["id"].startswith("CVE-")), "")
        )
        releases = ((tracker.get(source) or {}).get(cve) or {}).get("releases") or {}
        shipped = {
            ver
            for name, info in releases.items()
            if own_release and name.split("-")[0] == own_release
            for ver in (info.get("repositories") or {}).values()
        }
        if not releases or version in shipped:
            continue
        for release, info in sorted(releases.items()):
            fixed = info.get("fixed_version") or ""
            if info.get("status") == "resolved" and fixed and fixed != "0" and compare(version, fixed) >= 0:
                out.append(
                    {
                        "vulnerability": v["id"],
                        "package": a["name"],
                        "version": a["version"],
                        "justification": "vulnerable_code_not_present",
                        "why": f"{source} {version} is rebuilt from a newer Debian release; Debian {release} "
                        f"fixed this in {fixed}. The scanner checks Debian {distro.get('version', '')}'s data, which "
                        f"has no fixed version.",
                    }
                )
                break
    return out


# --- dpkg version comparison (deb-version(7)) ---

_EPOCH = re.compile(r"^(\d+):")


def _split(v: str) -> tuple[int, str, str]:
    m = _EPOCH.match(v)
    epoch = int(m.group(1)) if m else 0
    v = v[m.end() :] if m else v
    upstream, _, revision = v.rpartition("-") if "-" in v else (v, "", "0")
    return epoch, upstream, revision


def _order(c: str) -> int:
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _compare_part(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            bc = _order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ac != bc:
                return -1 if ac < bc else 1
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = (a[i] > b[j]) - (a[i] < b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def compare(a: str, b: str) -> int:
    """-1, 0 or 1 as dpkg --compare-versions orders a and b."""
    ea, ua, ra = _split(a)
    eb, ub, rb = _split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _compare_part(ua, ub) or _compare_part(ra, rb)


def archive_names(codename: str, arch: str = "amd64") -> set[str]:
    """Binary package names Debian ships for a release (main, contrib, non-free, updates, security): a package
    installed under any other name comes from outside Debian, and Grype has no data for it."""
    import lzma

    names: set[str] = set()
    for base, suite in (
        ("https://deb.debian.org/debian", codename),
        ("https://deb.debian.org/debian", f"{codename}-updates"),
        ("https://security.debian.org/debian-security", f"{codename}-security"),
    ):
        for comp in ("main", "contrib", "non-free", "non-free-firmware"):
            url = f"{base}/dists/{suite}/{comp}/binary-{arch}/Packages.xz"
            try:
                req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310 (fixed https URLs)
                with urllib.request.urlopen(req, timeout=120) as r:  # noqa: S310
                    data = lzma.decompress(r.read())
            except (urllib.error.URLError, OSError, lzma.LZMAError):
                continue  # a suite or component that doesn't exist (e.g. no updates yet)
            names.update(m.group(1).decode() for m in re.finditer(rb"^Package: (\S+)$", data, re.M))
    return names
