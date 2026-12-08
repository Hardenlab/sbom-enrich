"""Build ID -> the distribution package a file came from, asked to public debuginfod servers.

Distributions publish the debug information of every build, indexed by build ID. A server's answer names the
package archive the build belongs to (header X-DEBUGINFOD-ARCHIVE), so a library copied out of a Debian package
(into another image, a wheel, /opt) is still known as exactly that package and version. Only builds of the
distributions the server indexes are found; software built by its own project (most wheels' libraries) is not.

Network access, opt-in. Answers are cached in a JSON file (build ID -> archive, or "" for not found).
"""

import json
import os
import re
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from .sbom import Component

SERVER = "https://debuginfod.elfutils.org"  # federates Debian, Ubuntu, Fedora, CentOS Stream, openSUSE, Arch, ...
USER_AGENT = "sbom-enrich (debuginfod lookup)"
TIMEOUT = 20
# .../debian-debug/main/z/zlib/zlib1g-dbgsym_1.3.dfsg+really1.3.1-1+deb13u1_amd64.deb
DEB = re.compile(
    r"/(?:debian|ubuntu)[^/]*/(?:pool/)?[a-z-]+/(?:lib)?[a-z0-9]/([^/]+)/([^/_]+?)-dbg(?:sym)?_([^_]+)_([a-z0-9]+)\.d?deb$"
)
DEB_RELEASE = re.compile(r"[+~]deb(\d+)u\d+")


class Lookup:
    def __init__(self, cache_path: str | None, server: str = SERVER):
        self.server = server.rstrip("/")
        self.cache_path = cache_path
        self.cache: dict[str, str] = {}
        if cache_path and os.path.exists(cache_path):
            with open(cache_path) as f:
                self.cache = json.load(f)

    def archives(self, build_ids: list[str]) -> dict[str, str]:
        """build ID -> archive path on the server ("" when not found)."""
        todo = sorted({b for b in build_ids if b and b not in self.cache})
        with ThreadPoolExecutor(8) as pool:
            for b, archive in zip(todo, pool.map(self._ask, todo), strict=True):
                if archive is not None:  # None: the server could not be asked; try again next time
                    self.cache[b] = archive
        if self.cache_path:
            with open(self.cache_path, "w") as f:
                json.dump(self.cache, f, indent=0, sort_keys=True)
        return {b: self.cache.get(b, "") for b in build_ids}

    def _ask(self, build_id: str) -> str | None:
        if not self.server.startswith("https://"):
            raise ValueError(f"debuginfod server must be https: {self.server}")
        req = urllib.request.Request(  # noqa: S310 (https checked above)
            f"{self.server}/buildid/{build_id}/debuginfo", method="HEAD", headers={"User-Agent": USER_AGENT}
        )
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:  # noqa: S310
                return r.headers.get("X-DEBUGINFOD-ARCHIVE", "") or "(found)"
        except urllib.error.HTTPError as e:
            return "" if e.code in (400, 404) else None
        except (urllib.error.URLError, TimeoutError, OSError):
            return None


def component(archive: str, default_distro: str) -> Component | None:
    """The package an archive path names, as a component Grype checks against that distribution's data.
    default_distro ("debian:13") is used when the version doesn't say the release."""
    m = DEB.search(archive)
    if not m:
        return None
    source, package, version, arch = m.groups()
    family = "ubuntu" if "/ubuntu" in archive else "debian"
    rel = DEB_RELEASE.search(version)
    release = (
        rel.group(1)
        if rel and family == "debian"
        else (default_distro.partition(":")[2] if default_distro.startswith(family + ":") else "")
    )
    qualifiers = f"arch={arch}&upstream={source}" + (f"&distro={family}-{release}" if release else "")
    return Component(
        package,
        version,
        "debuginfod",
        f"build ID of {package} {version} ({os.path.basename(archive)})",
        type="deb",
        purl=f"pkg:deb/{family}/{package}@{version}?{qualifiers}",
    )
