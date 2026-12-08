"""Enriches Syft's SBOM of an image with what Syft misses, and says which native code no method identifies.

Syft lists what package managers recorded (dpkg, pip, ...). Native code without such a record goes unchecked:
libraries bundled inside Python wheels, programs downloaded or built from source, libraries linked statically into
another file. For every ELF file of the image this finds who it belongs to and, where no package record covers it,
identifies it by these methods, most authoritative first (sbom.METHODS):

  build          an SBOM the image's own build wrote in /usr/share/sbom/
  embedded-sbom  SBOMs the packages ship (PEP 770 in wheels: Pillow's bundled libraries, auditwheel's, Rust crates)
  package-note   the ELF package note (distribution packages copied outside the package manager)
  debuginfod     the build ID, looked up on public debuginfod servers (opt-in, network)
  self-report    the library's own answer, asked in an isolated container (opt-in, see selfreport.py)
  soname, path, string   the library's name, path or version banner (last resort, fingerprints.py)

Each component found is added to the SBOM with a CPE (vendor:product from Grype's database) or a package URL, so
Grype checks it like any other; the coverage report lists every ELF file, how it is covered, and what is not.
"""

import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from . import cpe as cpelib
from . import debuginfod as dilib
from . import elf, embedded, fingerprints, rootfs
from .sbom import Component, artifact, existing

PRIORITY = ["build", "embedded-sbom", "package-note", "debuginfod", "self-report", "soname", "path", "string", "label"]
LANGUAGE_TYPES = ("python", "npm", "gem", "java-archive", "rust-crate", "dotnet", "php-composer")


@dataclass
class FileRecord:
    path: str
    category: str  # distro | package | binary | unowned
    owner: str = ""
    vendored: bool = False  # a library a language package bundles (auditwheel's <name>.libs/)
    build_id: str = ""
    components: list[Component] = field(default_factory=list)


@dataclass
class Options:
    grype_db: str | None = None
    debuginfod: dilib.Lookup | None = None
    self_report: list[Component] = field(default_factory=list)
    labels: list[Component] = field(default_factory=list)
    debian_names: set[str] | None = None  # the distribution's package names, to tell third-party .debs


def owners(sbom: dict) -> tuple[dict[str, tuple[str, str]], list[tuple[str, str]]]:
    """path -> (category, owner), and folder prefixes owned by a binary Syft identified."""
    owned: dict[str, tuple[str, str]] = {}
    prefixes: list[tuple[str, str]] = []
    for a in sbom.get("artifacts", []):
        md = a.get("metadata") or {}
        if a.get("type") in ("deb", "rpm", "apk", "alpm"):
            for f in md.get("files") or []:
                for path in usrmerge(f["path"]):
                    owned[path] = ("distro", md.get("package", a["name"]))
        elif a.get("type") in LANGUAGE_TYPES:
            root = md.get("sitePackagesRootPath") or ""
            for f in md.get("files") or []:
                p = f["path"] if f["path"].startswith("/") else str(PurePosixPath(root, f["path"]))
                owned.setdefault(_clean(p), ("package", a["name"]))
        else:
            for loc in a.get("locations") or []:
                if (loc.get("annotations") or {}).get("evidence") != "primary":
                    continue
                owner = f"{a['name']} {a.get('version', '')}".strip()
                owned.setdefault(loc["path"], ("binary", owner))
                # the library folder named after the program (<prefix>/lib/postgresql/ next to <prefix>/bin/postgres)
                m = re.match(r"^(.*)/s?bin/([^/]+)$", loc["path"])
                if m and a.get("type") == "binary" and not a["name"].startswith("python"):  # python: lib-dynload below
                    for name in {a["name"], m.group(2)}:
                        for lib in ("lib", "lib64"):
                            prefixes.append((f"{m.group(1)}/{lib}/{name}/", owner))
                # CPython's own extension modules and library, next to the interpreter Syft identified
                m = re.match(r"^(.*)/bin/python(\d+\.\d+)$", loc["path"])
                if a["name"] == "python" and m:
                    prefixes.append((f"{m.group(1)}/lib/python{m.group(2)}/lib-dynload/", f"python {a['version']}"))
                    owned.setdefault(
                        f"{m.group(1)}/lib/libpython{m.group(2)}.so.1.0", ("binary", f"python {a['version']}")
                    )
    return owned, prefixes


#: Merged /usr (Debian 12 and later, Fedora, ...): /bin, /sbin and /lib* are links to their /usr folders, so the
#: package manager may record /bin/gzip for the file found at /usr/bin/gzip, or the other way round.
USRMERGE = ("/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/")


def usrmerge(path: str) -> tuple[str, ...]:
    """The path and its other name under a merged /usr."""
    if path.startswith(USRMERGE):
        return path, "/usr" + path
    if path.startswith("/usr/") and path[4:].startswith(USRMERGE):
        return path, path[4:]
    return (path,)


def _clean(p: str) -> str:
    parts: list[str] = []
    for x in p.split("/"):
        if x == "..":
            if parts:
                parts.pop()
        elif x and x != ".":
            parts.append(x)
    return "/" + "/".join(parts)


def run(sbom: dict, source: str, opts: Options) -> dict:
    """Adds the components found to sbom (in place); returns the coverage report."""
    with cpelib.Resolver(opts.grype_db) as resolver:
        return _run(sbom, source, opts, resolver)


def _run(sbom: dict, source: str, opts: Options, resolver: cpelib.Resolver) -> dict:
    owned, prefixes = owners(sbom)
    files: list[FileRecord] = []
    sboms: dict[str, list[Component]] = {}  # SBOM path -> its components
    for entry in rootfs.walk(source):
        if embedded.is_sbom(entry.path, entry.size):
            with entry.content() as f:
                sboms[entry.path] = embedded.components(entry.path, f.read())
            continue
        if entry.head != elf.MAGIC:
            continue
        category, owner = owned.get(entry.path, ("unowned", ""))
        if category == "unowned":
            owner = next((o for d, o in prefixes if entry.path.startswith(d)), "")
            category = "binary" if owner else category
        rec = FileRecord(entry.path, category, owner, vendored=category == "package" and ".libs/" in entry.path)
        files.append(rec)
        if category == "distro":
            continue  # the distribution's data covers it
        with entry.content() as f:
            info = elf.parse(f) or elf.ElfInfo()
            rec.build_id = info.build_id
            if info.package.get("name") and info.package.get("version") and category == "unowned":
                rec.components.append(_note_component(info.package, entry.path))
            rec.components += fingerprints.from_name(entry.path)
            rec.components += fingerprints.from_comment(entry.path, info.comment)
            rec.components += fingerprints.from_content(f, info.needed)

    by_path = {r.path: r for r in files}
    _attach_declared(sboms, files, owned)
    for c in opts.self_report:
        for p in c.locations:
            if p in by_path and by_path[p].category != "distro":
                by_path[p].components.append(Component(**{**c.__dict__, "locations": []}))
    for c in opts.labels:
        _attach(c, c.locations, by_path)
    if opts.debuginfod:
        distro = sbom.get("distro") or {}
        default = f"{distro.get('id', '')}:{distro.get('versionID', '')}"
        todo = [r for r in files if r.build_id and (r.vendored or (r.category == "unowned" and not r.components))]
        found = opts.debuginfod.archives([r.build_id for r in todo])
        for r in todo:
            archive = found.get(r.build_id)
            if archive:
                c = dilib.component(archive, default)
                if c:
                    r.components.insert(0, c)

    # one SBOM artifact per component, at every file it was found in; what the SBOM already has is not added again
    have = existing(sbom)
    merged: dict[tuple, tuple[Component, dict[str, str]]] = {}
    for r in files:
        for c in _best(r.components):
            _resolve(c, resolver)
            merged.setdefault(c.key(), (c, {}))[1][r.path] = f"{c.evidence}"
    # declared components not matched to a file are kept too, located at their SBOM (or the image's root)
    floating = [(path, c) for path, comps in sboms.items() for c in comps]
    floating += [("/", c) for c in [*opts.labels, *opts.self_report]]
    for path, c in floating:
        _resolve(c, resolver)
        if c.key() not in merged:
            merged[c.key()] = (c, {path: c.evidence})
    added = []
    for _key, (c, where) in sorted(merged.items(), key=lambda kv: (kv[0][0], kv[0][1])):
        if _already(c, have):
            continue
        sbom.setdefault("artifacts", []).append(artifact(c, where))
        added.append(c)
    return _coverage(files, added, opts, sboms)


def _note_component(note: dict, path: str) -> Component:
    kind, name, version = note.get("type", ""), note["name"], note["version"]
    os_id = (note.get("os") or "").lower()
    evidence = f"package note {kind} {name} {version}"
    if kind == "deb" and os_id in ("debian", "ubuntu"):
        return Component(
            name,
            version,
            "package-note",
            evidence,
            type="deb",
            purl=f"pkg:deb/{os_id}/{name}@{version}?upstream={name}",
        )
    if kind == "rpm" and os_id:
        rel = note.get("osVersion", "")
        return Component(
            name,
            version,
            "package-note",
            evidence,
            type="rpm",
            purl=f"pkg:rpm/{os_id}/{name}@{version}" + (f"?distro={os_id}-{rel}" if rel else ""),
        )
    return Component(name, version, "package-note", evidence)


def _attach_declared(sboms: dict[str, list[Component]], files: list[FileRecord], owned: dict) -> None:
    """Gives each declared component the files it covers: those its SBOM names (evidence.occurrences), or, for a
    wheel's SBOM, the wheel's libraries whose name matches the component's."""
    by_path = {r.path: r for r in files}
    for path, comps in sboms.items():
        package = owned.get(path, ("", ""))[1]
        siblings = [r for r in files if r.category == "package" and r.owner == package] if package else []
        for c in comps:
            if c.locations:
                _attach(c, c.locations, by_path)
                continue
            for r in siblings:
                if _name_matches(PurePosixPath(r.path).name, c):
                    r.components.append(Component(**{**c.__dict__, "locations": []}))


def _attach(c: Component, locations: list[str], by_path: dict[str, FileRecord]) -> None:
    for loc in locations:
        targets = [r for p, r in by_path.items() if p.startswith(loc)] if loc.endswith("/") else [by_path.get(loc)]
        for r in targets:
            if r is not None:
                r.components.append(Component(**{**c.__dict__, "locations": []}))


# library file stems for component names that don't contain them
STEMS = {
    "little cms": ["lcms"],
    "little cms 2": ["lcms"],
    "libjpeg / libjpeg-turbo": ["jpeg", "turbojpeg"],
    "libjpeg-turbo": ["jpeg", "turbojpeg"],
    "openjpeg": ["openjp2"],
    "libwebp": ["webp", "sharpyuv"],
    "zlib": ["z"],
    "libxau": ["xau"],
    "libxcb": ["xcb"],
    "libgomp": ["gomp"],
}


def _name_matches(filename: str, c: Component) -> bool:
    stem = re.sub(r"(?:-[0-9a-f]{8})?\.so.*$", "", filename).lower()
    stem = stem[3:] if stem.startswith("lib") else stem
    name = c.name.lower()
    wanted = STEMS.get(name) or [re.sub(r"^lib", "", re.sub(r"[^a-z0-9]+", "", re.sub(r"\s*\d+$", "", name)))]
    return any(stem == w or (len(w) >= 3 and stem.startswith(w)) for w in wanted)


def _best(components: list[Component]) -> list[Component]:
    """Per component name (or vendor:product) and version, the finding of the most authoritative method."""
    best: dict[tuple, Component] = {}
    for c in components:
        k = (c.purl.split("@")[0] if c.purl else (c.vendor_product or _norm(c.name)), c.version)
        if k not in best or PRIORITY.index(c.method) < PRIORITY.index(best[k].method):
            best[k] = c
    return list(best.values())


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", re.sub(r"^lib", "", name.lower()))


def _resolve(c: Component, resolver: cpelib.Resolver) -> None:
    if not c.cpe and not c.vendor_product and c.type == "binary":
        c.vendor_product = resolver.vendor_product(c.name) or ""


def _already(c: Component, have: set[tuple]) -> bool:
    if c.purl and (c.purl.split("?")[0].split("#")[0].rsplit("@", 1)[0], c.version) in have:
        return True
    return c.type != "binary" and (c.name.lower(), c.version) in have


def _coverage(files: list[FileRecord], added: list[Component], opts: Options, sboms: dict) -> dict:
    out_files = []
    summary: Counter = Counter()
    methods: Counter = Counter()
    for r in files:
        comps = _best(r.components)
        status = r.category
        if r.category == "distro" and opts.debian_names is not None and r.owner not in opts.debian_names:
            status = "third-party"
        elif r.category == "unowned":
            status = "identified" if comps else "unknown"
        elif r.vendored and not comps:
            status = "unknown"  # a bundled library: the package's own advisories don't cover it
        summary[status] += 1
        for c in comps:
            methods[c.method] += 1
        entry = {"path": r.path, "status": status, "owner": r.owner}
        if r.vendored:
            entry["vendored"] = True
        if comps:
            entry["components"] = [
                {
                    "name": c.name,
                    "version": c.version,
                    "method": c.method,
                    "evidence": c.evidence,
                    "id": c.cpe or (cpelib.cpe(c.vendor_product, c.version) if c.vendor_product else c.purl),
                }
                for c in sorted(comps, key=lambda c: PRIORITY.index(c.method))
            ]
        out_files.append(entry)
    unresolved = sorted(
        {f"{c.name} {c.version}" for c in added if c.type == "binary" and not c.cpe and not c.vendor_product}
    )
    return {
        "summary": dict(summary),
        "methods": dict(methods),
        "added": len(added),
        "no_cpe": unresolved,  # components Grype can only match by name: no advisory names them in its database
        "third_party_packages": sorted(
            {
                r.owner
                for r in files
                if r.category == "distro" and opts.debian_names is not None and r.owner not in opts.debian_names
            }
        ),
        "embedded_sboms": sorted(sboms),
        "files": out_files,
    }


def resolve_cpes(sbom: dict, grype_db: str) -> int:
    """Gives a CPE to the components this tool added without one (run where Grype's database is, e.g. after an
    enrichment made elsewhere without it). Returns how many got one."""
    n = 0
    with cpelib.Resolver(grype_db) as resolver:
        for a in sbom.get("artifacts", []):
            if not str(a.get("foundBy", "")).startswith("sbom-enrich/") or a.get("cpes") or a.get("type") != "binary":
                continue
            vp = resolver.vendor_product(a["name"])
            if vp:
                a["cpes"] = [{"cpe": cpelib.cpe(vp, a["version"]), "source": "nvd-cpe-dictionary"}]
                n += 1
    return n
