"""Syft JSON SBOMs: the components found here are added as artifacts Grype matches like any other.

A component keeps where it was found and how (the method and the evidence), in each location's annotations, so a
finding on it can be traced back to the file and the reason.
"""

import hashlib
import re
from dataclasses import dataclass, field

from . import cpe as cpelib

CODENAMES = {"debian:11": "bullseye", "debian:12": "bookworm", "debian:13": "trixie", "debian:14": "forky"}
#: a version as written in labels and build names: 9.1, v22.11.0, a git build n9.1-10-g918444b930 (-> 9.1)
LABEL_VERSION = re.compile(r"[nv]?(\d+(?:\.\d+)*)(?:[-+].*)?")

#: How a component was found, from the most to the least authoritative. Reported per file in the coverage.
METHODS = {
    "build": "declared by the image's own build",
    "embedded-sbom": "listed in an SBOM shipped inside the image (e.g. a Python wheel's, PEP 770)",
    "package-note": "named by the file's ELF package note",
    "debuginfod": "the file's build ID is a distribution's build (debuginfod)",
    "self-report": "reported by the library itself, asked in an isolated container",
    "soname": "the version in the library's file name",
    "path": "the version in the file's path",
    "string": "a version string inside the file",
    "label": "named by an image label",
}


@dataclass
class Component:
    name: str
    version: str
    method: str
    evidence: str
    type: str = "binary"  # Syft package type: binary, rust-crate, rpm, deb, python, ...
    purl: str = ""
    vendor_product: str = ""  # NVD vendor:product, for the CPE
    cpe: str = ""  # a full CPE given by the source, used as is
    locations: list[str] = field(default_factory=list)

    def key(self) -> tuple:
        return (self.purl or self.vendor_product or self.name.lower(), self.version)


def artifact(c: Component, evidence: dict[str, str]) -> dict:
    """The Syft artifact of a component; evidence: location -> why that location."""
    cpes = []
    if c.cpe:
        cpes.append({"cpe": c.cpe, "source": "declared"})
    elif c.vendor_product:
        cpes.append({"cpe": cpelib.cpe(c.vendor_product, c.version), "source": "nvd-cpe-dictionary"})
    purl = c.purl or f"pkg:generic/{_purl_name(c.name)}@{c.version}"
    digest = hashlib.sha256(f"{c.method}|{purl}|{c.version}".encode()).hexdigest()[:16]
    locations = [
        {"path": p, "accessPath": p, "annotations": {"evidence": "primary", "sbom-enrich": f"{c.method}: {ev}"}}
        for p, ev in sorted(evidence.items())
    ] or [
        {
            "path": "/",
            "accessPath": "/",
            "annotations": {"evidence": "primary", "sbom-enrich": f"{c.method}: {c.evidence}"},
        }
    ]
    return {
        "id": f"sbom-enrich-{digest}",
        "name": c.name,
        "version": c.version,
        "type": c.type,
        "foundBy": f"sbom-enrich/{c.method}",
        "locations": locations,
        "licenses": [],
        "language": "rust" if c.type == "rust-crate" else "",
        "cpes": cpes,
        "purl": purl,
    }


def _purl_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._+-]+", "-", name.strip().lower()).strip("-") or "unknown"


def existing(sbom: dict) -> set[tuple]:
    """(purl or lower-case name, version) of the artifacts already in the SBOM."""
    out = set()
    for a in sbom.get("artifacts", []):
        out.add((a.get("name", "").lower(), a.get("version")))
        if a.get("purl"):
            out.add((a["purl"].split("?")[0].split("#")[0].rsplit("@", 1)[0], a.get("version")))
    return out


def set_distro(sbom: dict, distro: str) -> None:
    """Rewrites the SBOM's distribution (e.g. "debian:12"), for images whose /etc/os-release names the wrong one."""
    name, _, version = distro.partition(":")
    codename = CODENAMES.get(distro, "")
    sbom["distro"] = {
        **sbom.get("distro", {}),
        "id": name,
        "versionID": version,
        "versionCodename": codename,
        "version": f"{version} ({codename})" if codename else version,
        "prettyName": f"{name} {version} (set by sbom-enrich)",
    }


def label_component(name: str, version: str, resolver: cpelib.Resolver) -> Component:
    """A component named by a label (software nothing else recognises, e.g. an FFmpeg built from git)."""
    found = LABEL_VERSION.fullmatch(version.strip())
    if not found:
        raise ValueError(f"{name}: version {version!r} not understood")
    vp = resolver.vendor_product(name) or f"{name.lower()}:{name.lower()}"
    return Component(name, found.group(1), "label", f"label {name}={version}", vendor_product=vp)
