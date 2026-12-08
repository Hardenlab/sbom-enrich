"""sbom-enrich command line.

sbom-enrich enrich <sbom.json> <rootfs> [options]
    rootfs: a tar of the file system ("-" for stdin: docker export), a directory, or docker-archive:<path> (what
    docker save writes). Rewrites the Syft JSON SBOM (or writes --output) with the components found; --coverage
    writes the report; --stdout prints {"sbom": ..., "coverage": ...} instead of writing files
    --grype-db <vulnerability.db>   resolve NVD vendor:product names from Grype's database
    --online                        ask debuginfod for build IDs; tell third-party .debs from Debian's archive
    --cache-dir <dir>               keep the online answers between runs
    --self-report <probe output>    versions the libraries reported (see `sbom-enrich probe`)
    --distro <debian:12>            the image's real distribution, when /etc/os-release is wrong
    --add <name>=<version>[@<path>] a component nothing else recognises (e.g. from an image label)
sbom-enrich resolve <sbom.json> --grype-db <vulnerability.db>
    gives a CPE to the components an enrichment without the database added (rewrites the SBOM)
sbom-enrich probe
    prints probe.py, to run with the image's Python in an isolated container (python3 -I - < probe.py)
sbom-enrich fixed-elsewhere <grype.json> [--cache-dir <dir>]
    prints, as JSON, the findings on Debian packages a newer Debian release has fixed at the installed version
"""

import argparse
import json
import os
import sys

from . import __version__, cpe, debian, debuginfod, enrich, selfreport
from .sbom import label_component, set_distro


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sbom-enrich", description=__doc__.splitlines()[0])
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("enrich")
    e.add_argument("sbom")
    e.add_argument("rootfs")
    e.add_argument("--output")
    e.add_argument("--coverage")
    e.add_argument("--grype-db")
    e.add_argument("--online", action="store_true")
    e.add_argument("--cache-dir")
    e.add_argument("--self-report")
    e.add_argument("--distro")
    e.add_argument("--add", action="append", default=[])
    e.add_argument("--stdout", action="store_true")
    r = sub.add_parser("resolve")
    r.add_argument("sbom")
    r.add_argument("--grype-db", required=True)
    sub.add_parser("probe")
    f = sub.add_parser("fixed-elsewhere")
    f.add_argument("grype")
    f.add_argument("--cache-dir")
    a = p.parse_args(argv)

    if a.cmd == "probe":
        sys.stdout.write(selfreport.probe_source())
        return 0
    if a.cmd == "resolve":
        with open(a.sbom) as fh:
            sbom = json.load(fh)
        n = enrich.resolve_cpes(sbom, a.grype_db)
        with open(a.sbom, "w") as fh:
            json.dump(sbom, fh)
        print(f"sbom-enrich: {n} components given a CPE", file=sys.stderr)
        return 0
    if a.cmd == "fixed-elsewhere":
        with open(a.grype) as fh:
            grype = json.load(fh)
        found = debian.fixed_elsewhere(grype, debian.load_tracker(a.cache_dir))
        json.dump(found, sys.stdout, indent=1)
        print()
        return 0

    with open(a.sbom) as fh:
        sbom = json.load(fh)
    if a.distro:
        set_distro(sbom, a.distro)
    resolver = cpe.Resolver(None)  # labels: the table is enough; enrich.run opens the database itself
    opts = enrich.Options(grype_db=a.grype_db)
    for spec in a.add:
        name, _, rest = spec.partition("=")
        version, _, path = rest.partition("@")
        c = label_component(name, version, resolver)
        c.locations = [path] if path else []
        opts.labels.append(c)
    errors = []
    if a.self_report:
        opts.self_report, errors = selfreport.load(a.self_report)
    if a.online:
        cache = os.path.join(a.cache_dir, "debuginfod.json") if a.cache_dir else None
        opts.debuginfod = debuginfod.Lookup(cache)
        distro = sbom.get("distro") or {}
        if distro.get("id") == "debian" and distro.get("versionCodename"):
            opts.debian_names = debian.archive_names(distro["versionCodename"]) or None
    report = enrich.run(sbom, a.rootfs, opts)
    report["self_report_errors"] = errors
    if a.stdout:
        json.dump({"sbom": sbom, "coverage": report}, sys.stdout)
    else:
        with open(a.output or a.sbom, "w") as fh:
            json.dump(sbom, fh)
    if a.coverage and not a.stdout:
        with open(a.coverage, "w") as fh:
            json.dump(report, fh, indent=1)
    s = report["summary"]
    print(
        f"sbom-enrich: {sum(s.values())} ELF files: " + ", ".join(f"{k} {v}" for k, v in sorted(s.items())),
        file=sys.stderr,
    )
    print(
        f"sbom-enrich: {report['added']} components added; methods: "
        + ", ".join(f"{k} {v}" for k, v in sorted(report["methods"].items())),
        file=sys.stderr,
    )
    for err in errors:
        print(f"sbom-enrich: self-report {err['module']}: {err['error']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
