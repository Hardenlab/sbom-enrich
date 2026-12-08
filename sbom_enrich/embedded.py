"""SBOMs shipped inside the image: what the producers of a package say it contains.

- Python wheels: PEP 770 puts SBOMs in `<name>.dist-info/sboms/`. Pillow lists the libraries it bundles (FreeType,
  libtiff, libwebp, ...); auditwheel lists the system libraries it copied in, as packages of the distribution it
  built on (e.g. AlmaLinux 8's libgomp); maturin lists the Rust crates compiled in.
- The image's own build: CycloneDX or SPDX files in /usr/share/sbom/ (method "build"), for what the build put in
  without a package manager (a program downloaded or compiled from source). A CycloneDX component can name its
  files in evidence.occurrences (a path, or a folder ending in "/"), so the coverage knows which files it covers.
- Anything else: CycloneDX (`*.cdx.json`, `bom.json`) or SPDX (`*.spdx.json`) files next to a program.

Components the package manager's records already cover (the wheel itself, its own extension modules) are skipped.
"""

import json
import re
from urllib.parse import unquote

from .sbom import Component

#: files that are SBOMs by their path
PATH = re.compile(r"(?:\.dist-info/sboms/[^/]+\.json|/usr/share/sbom/.+\.json|\.(?:cdx|spdx)\.json|/bom\.json)$")
BUILD_DIR = "/usr/share/sbom/"
MAX_SIZE = 32 * 1024 * 1024
#: RPM release -> the distro qualifier Grype needs to pick the advisory data (el8 + almalinux -> almalinux-8)
EL_RELEASE = re.compile(r"\.el(\d+)")
NO_VERSION = {"", "none", "unknown", "noassertion", "1.x"}


def is_sbom(path: str, size: int) -> bool:
    return size <= MAX_SIZE and bool(PATH.search(path))


def components(path: str, data: bytes) -> list[Component]:
    try:
        doc = json.loads(data)
    except ValueError:
        return []
    if not isinstance(doc, dict):
        return []
    if doc.get("bomFormat") == "CycloneDX":
        items = list(_cyclonedx(doc))
    elif str(doc.get("spdxVersion", "")).startswith("SPDX-"):
        items = list(_spdx(doc))
    else:
        return []
    own = _own_package(path)
    method = "build" if path.startswith(BUILD_DIR) else "embedded-sbom"
    out = []
    for name, version, purl, cpe, files in items:
        if not name or str(version).strip().lower() in NO_VERSION:
            continue
        purl = unquote(purl or "")
        # the wheel itself and its extension modules (pkg:pypi/pillow@13.0.0#c-ext/...) are in pip's records
        if purl.startswith("pkg:pypi/") and ("#" in purl or (own and _norm(purl[9:].split("@")[0]) == own)):
            continue
        c = Component(name, str(version), method, f"SBOM {path}", cpe=cpe or "", locations=files)
        if purl.startswith("pkg:cargo/"):
            c.type, c.purl = "rust-crate", purl.split("?")[0]
        elif purl.startswith("pkg:rpm/"):
            c.type, c.purl = "rpm", _rpm_purl(purl, str(version))
        elif purl.startswith(
            ("pkg:deb/", "pkg:apk/", "pkg:pypi/", "pkg:npm/", "pkg:golang/", "pkg:gem/", "pkg:maven/")
        ):
            c.type, c.purl = purl[4 : purl.index("/")], purl
            c.type = {"pypi": "python", "golang": "go-module", "maven": "java-archive", "apk": "apk"}.get(
                c.type, c.type
            )
        elif purl.startswith("pkg:generic/") and "download_url=file:" not in purl:
            c.purl = purl.split("?")[0]
        if purl and "download_url=file:" in purl:
            continue  # a crate of the project itself (a path dependency), not something published
        out.append(c)
    return out


def _cyclonedx(doc: dict):
    stack = list(doc.get("components") or [])
    while stack:
        c = stack.pop(0)
        if not isinstance(c, dict):
            continue
        if c.get("type") not in ("operating-system", "file", "data"):
            files = [o.get("location", "") for o in ((c.get("evidence") or {}).get("occurrences") or [])]
            yield (
                c.get("name", ""),
                c.get("version") or "",
                c.get("purl", ""),
                c.get("cpe", ""),
                [f for f in files if f],
            )
        stack.extend(c.get("components") or [])


def _spdx(doc: dict):
    described = set(doc.get("documentDescribes") or [])
    for p in doc.get("packages") or []:
        if p.get("SPDXID") in described:
            continue  # the package the document is about
        purl = cpe = ""
        for ref in p.get("externalRefs") or []:
            if ref.get("referenceType") == "purl":
                purl = ref.get("referenceLocator", "")
            elif ref.get("referenceType") in ("cpe23Type", "cpe22Type"):
                cpe = cpe or ref.get("referenceLocator", "")
        yield p.get("name", ""), p.get("versionInfo") or "", purl, cpe, []


def _own_package(path: str) -> str:
    """The wheel's normalised name for an SBOM inside its .dist-info."""
    m = re.search(r"/([^/]+?)-[^/-]+\.dist-info/sboms/", path)
    return _norm(m.group(1)) if m else ""


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _rpm_purl(purl: str, version: str) -> str:
    """Adds the distro qualifier (almalinux-8 from an .el8 release), so Grype checks the package against that
    distribution's data even inside an image of another one."""
    if "distro=" in purl:
        return purl
    m, namespace = EL_RELEASE.search(version), purl[8:].split("/")[0]
    if not m:
        return purl
    return purl + ("&" if "?" in purl else "?") + f"distro={namespace}-{m.group(1)}"
