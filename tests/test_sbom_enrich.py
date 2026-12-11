import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path

from sbom_enrich import cpe, debian, elf, embedded, enrich, fingerprints, selfreport
from sbom_enrich.sbom import label_component, set_distro

TRUE = shutil.which("true")


class DebianVersions(unittest.TestCase):
    CASES = [  # noqa: RUF012
        ("1.0", "1.0", 0),
        ("1.0-1", "1.0-2", -1),
        ("1:1.0", "2.0", 1),
        ("1.0~rc1", "1.0", -1),
        ("2.41.5-0+deb13u1", "2.42-1", -1),
        ("2.11.0-2", "2.10.0-1", 1),
        ("1.0a", "1.0", 1),
        ("1.0+b1", "1.0", 1),
        ("6.6+20260608-2", "6.5+20250216-2", 1),
        ("3.54.1-2", "3.54.1-2", 0),
        ("1.10", "1.9", 1),
        ("1.0-0", "1.0", 0),
    ]

    def test_known(self):
        for a, b, want in self.CASES:
            self.assertEqual(debian.compare(a, b), want, (a, b))
            self.assertEqual(debian.compare(b, a), -want, (b, a))

    @unittest.skipUnless(shutil.which("dpkg"), "dpkg not installed")
    def test_same_as_dpkg(self):
        for a, b, _ in self.CASES:
            for op, want in (("lt", -1), ("eq", 0), ("gt", 1)):
                is_op = subprocess.run(["dpkg", "--compare-versions", a, op, b]).returncode == 0
                self.assertEqual(is_op, debian.compare(a, b) == want, (a, op, b))


class FixedElsewhere(unittest.TestCase):
    TRACKER = {  # noqa: RUF012
        "expat": {
            "CVE-1": {
                "releases": {
                    "trixie": {"status": "open", "repositories": {"trixie": "2.7.1-2"}},
                    "sid": {"status": "resolved", "fixed_version": "2.10.0-1", "repositories": {"sid": "2.11.0-2"}},
                }
            }
        },
        "util-linux": {
            "CVE-2": {
                "releases": {
                    "trixie": {"status": "open", "repositories": {"trixie": "2.41.5-0+deb13u1"}},
                    "sid": {"status": "resolved", "fixed_version": "2.41-1"},
                }
            }
        },
    }

    @staticmethod
    def match(name, version, source, source_version=None):
        up = {"name": source, **({"version": source_version} if source_version else {})}
        return {
            "artifact": {"type": "deb", "name": name, "version": version, "upstreams": [up]},
            "vulnerability": {"id": "CVE-1" if source == "expat" else "CVE-2", "fix": {"state": "not-fixed"}},
        }

    def test_rebuilt_from_newer_release(self):
        grype = {
            "distro": {"name": "debian", "version": "13"},
            "matches": [self.match("libexpat1", "2.11.0-2", "expat")],
        }
        found = debian.fixed_elsewhere(grype, self.TRACKER)
        self.assertEqual([(f["vulnerability"], f["package"]) for f in found], [("CVE-1", "libexpat1")])
        self.assertIn("sid fixed this in 2.10.0-1", found[0]["why"])

    def test_release_own_build_keeps_its_verdict(self):
        # the trixie build is numbered above sid's fix but is trixie's own package: not claimed
        grype = {
            "distro": {"name": "debian", "version": "13"},
            "matches": [
                self.match("login", "1:4.16.0-2+really2.41.5-0+deb13u1", "util-linux", "2.41.5-0+deb13u1"),
                self.match("libexpat1", "2.7.1-2", "expat"),
            ],
        }
        self.assertEqual(debian.fixed_elsewhere(grype, self.TRACKER), [])

    def test_older_than_fix(self):
        grype = {
            "distro": {"name": "debian", "version": "13"},
            "matches": [self.match("libexpat1", "2.9.0-1", "expat")],
        }
        self.assertEqual(debian.fixed_elsewhere(grype, self.TRACKER), [])


class Cpe(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "vulnerability.db")
        con = sqlite3.connect(self.db)
        con.execute("CREATE TABLE cpes (id INTEGER PRIMARY KEY, part TEXT, vendor TEXT, product TEXT)")
        con.execute(
            "CREATE TABLE affected_cpe_handles (id INTEGER PRIMARY KEY, vulnerability_id INTEGER, cpe_id INTEGER)"
        )
        rows = [
            (1, "a", "webmproject", "libwebp"),
            (2, "a", "harfbuzz_project", "harfbuzz"),
            (3, "a", "golang", "tiff"),
            (4, "a", "libtiff", "libtiff"),
        ]
        con.executemany("INSERT INTO cpes VALUES (?, ?, ?, ?)", rows)
        con.executemany(
            "INSERT INTO affected_cpe_handles (vulnerability_id, cpe_id) VALUES (?, ?)",
            [(1, 1), (2, 2), (3, 3), (4, 4), (5, 4)],
        )
        con.commit()
        con.close()

    def tearDown(self):
        self.tmp.cleanup()

    def test_vendor_from_database(self):
        r = cpe.Resolver(self.db)
        self.addCleanup(r.close)
        self.assertEqual(r.vendor_product("libwebp"), "webmproject:libwebp")
        self.assertEqual(r.vendor_product("HarfBuzz"), "harfbuzz_project:harfbuzz")
        self.assertEqual(r.vendor_product("libtiff"), "libtiff:libtiff")
        self.assertIsNone(r.vendor_product("libimagequant"))

    def test_table_first(self):
        with cpe.Resolver(self.db) as r:
            self.assertEqual(r.vendor_product("Little CMS 2"), "littlecms:little_cms")
        self.assertEqual(cpe.Resolver(None).vendor_product("ffmpeg"), "ffmpeg:ffmpeg")

    def test_spellings(self):
        self.assertIn("little_cms", cpe.spellings("Little CMS 2"))
        self.assertIn("libjpeg-turbo", cpe.spellings("libjpeg / libjpeg-turbo"))

    def test_escape(self):
        self.assertEqual(cpe.cpe("a:b", "1.0+x"), "cpe:2.3:a:a:b:1.0\\+x:*:*:*:*:*:*:*")


class Embedded(unittest.TestCase):
    PILLOW = {  # noqa: RUF012
        "bomFormat": "CycloneDX",
        "components": [
            {"name": "PIL._imaging", "version": "13.0.0", "purl": "pkg:pypi/pillow@13.0.0#c-ext/PIL._imaging"},
            {"name": "pillow", "version": "13.0.0", "purl": "pkg:pypi/pillow@13.0.0"},
            {"name": "FreeType", "version": "2.14.3"},
            {"name": "pybind11", "version": None},
            {"name": "libXau", "version": "1.0.9-3.el8", "purl": "pkg:rpm/almalinux/libXau@1.0.9-3.el8"},
            {"name": "hf-xet", "version": "1.8.0", "purl": "pkg:cargo/hf-xet@1.8.0?download_url=file:///x"},
            {"name": "anyhow", "version": "1.0.103", "purl": "pkg:cargo/anyhow@1.0.103"},
        ],
    }

    def test_cyclonedx_in_wheel(self):
        path = "/usr/lib/python3/dist-packages/pillow-13.0.0.dist-info/sboms/pillow.cdx.json"
        self.assertTrue(embedded.is_sbom(path, 100))
        got = {(c.name, c.type, c.purl) for c in embedded.components(path, json.dumps(self.PILLOW).encode())}
        self.assertEqual(
            got,
            {
                ("FreeType", "binary", ""),
                ("libXau", "rpm", "pkg:rpm/almalinux/libXau@1.0.9-3.el8?distro=almalinux-8"),
                ("anyhow", "rust-crate", "pkg:cargo/anyhow@1.0.103"),
            },
        )

    def test_build_sbom_with_files(self):
        doc = {
            "bomFormat": "CycloneDX",
            "components": [
                {
                    "name": "ffmpeg",
                    "version": "9.1",
                    "cpe": "cpe:2.3:a:ffmpeg:ffmpeg:9.1:*:*:*:*:*:*:*",
                    "evidence": {"occurrences": [{"location": "/usr/lib/ffmpeg/"}]},
                }
            ],
        }
        [c] = embedded.components("/usr/share/sbom/hardenlab.cdx.json", json.dumps(doc).encode())
        self.assertEqual((c.method, c.locations), ("build", ["/usr/lib/ffmpeg/"]))

    def test_spdx(self):
        doc = {
            "spdxVersion": "SPDX-2.3",
            "documentDescribes": ["SPDXRef-root"],
            "packages": [
                {"SPDXID": "SPDXRef-root", "name": "app", "versionInfo": "1"},
                {
                    "SPDXID": "SPDXRef-z",
                    "name": "zlib",
                    "versionInfo": "1.3.1",
                    "externalRefs": [
                        {"referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a:zlib:zlib:1.3.1:*:*:*:*:*:*:*"}
                    ],
                },
            ],
        }
        [c] = embedded.components("/opt/app/app.spdx.json", json.dumps(doc).encode())
        self.assertEqual((c.name, c.cpe), ("zlib", "cpe:2.3:a:zlib:zlib:1.3.1:*:*:*:*:*:*:*"))

    def test_not_an_sbom(self):
        self.assertEqual(embedded.components("/x/bom.json", b"[1, 2]"), [])
        self.assertFalse(embedded.is_sbom("/usr/share/doc/x.json", 10))


class Fingerprints(unittest.TestCase):
    def test_string(self):
        import io

        data = io.BytesIO(b"\x7fELF....OpenSSL 3.6.5  1 Jul 2026....libcurl/8.23.1 ...")
        got = {(c.name, c.version) for c in fingerprints.from_content(data)}
        self.assertEqual(got, {("openssl", "3.6.5"), ("curl", "8.23.1")})

    def test_dynamically_linked_is_not_a_copy(self):
        import io

        data = io.BytesIO(b"\x7fELF built with OpenSSL 3.5.10 1 Dec 2026")
        self.assertEqual(fingerprints.from_content(data, ["libssl.so.3", "libc.so.6"]), [])

    def test_path_and_no_inference(self):
        got = {(c.name, c.version) for c in fingerprints.from_name("/package/admin/s6-2.13.2.0/command/s6-svc")}
        self.assertEqual(got, {("s6", "2.13.2.0")})
        # a version in a library's file name is not evidence: nothing is inferred from it
        self.assertEqual(fingerprints.from_name("/x/pillow.libs/liblzma-de26b416.so.5.8.4"), [])
        self.assertFalse(hasattr(fingerprints, "from_comment"))


@unittest.skipUnless(TRUE, "no ELF program to test with")
class Elf(unittest.TestCase):
    def test_parse(self):
        with open(TRUE, "rb") as f:
            info = elf.parse(f)
        self.assertRegex(info.build_id, r"^[0-9a-f]{40}$")
        self.assertTrue(any("libc" in n for n in info.needed), info.needed)

    def test_not_elf(self):
        import io

        self.assertIsNone(elf.parse(io.BytesIO(b"#!/bin/sh\n" * 10)))


@unittest.skipUnless(TRUE, "no ELF program to test with")
class Run(unittest.TestCase):
    """enrich.run on a directory: an unowned program with a copy of OpenSSL, a wheel with a bundled library and its
    SBOM, a distribution file, and a library nothing identifies."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        elf_bytes = Path(TRUE).read_bytes()
        site = root / "usr/lib/python3/dist-packages"
        (site / "pillow.libs").mkdir(parents=True)
        (site / "pillow-13.0.0.dist-info/sboms").mkdir(parents=True)
        (site / "pillow.libs/libfreetype-57f805ba.so.6.20.6").write_bytes(elf_bytes)
        (site / "pillow.libs/libmystery-12345678.so.1").write_bytes(elf_bytes)
        (site / "pillow-13.0.0.dist-info/sboms/pillow.cdx.json").write_text(json.dumps(Embedded.PILLOW))
        (root / "opt/app").mkdir(parents=True)
        (root / "opt/app/app").write_bytes(elf_bytes + b"OpenSSL 1.1.1k  25 Mar 2021")
        (root / "usr/bin").mkdir(parents=True)
        (root / "usr/bin/true").write_bytes(elf_bytes)
        files = [
            "pillow.libs/libfreetype-57f805ba.so.6.20.6",
            "pillow.libs/libmystery-12345678.so.1",
            "pillow-13.0.0.dist-info/sboms/pillow.cdx.json",
        ]
        self.sbom = {
            "distro": {"id": "debian", "versionID": "13"},
            "artifacts": [
                {
                    "name": "coreutils",
                    "version": "9.7-3",
                    "type": "deb",
                    "metadata": {"package": "coreutils", "files": [{"path": "/usr/bin/true"}]},
                },
                {
                    "name": "pillow",
                    "version": "13.0.0",
                    "type": "python",
                    "metadata": {
                        "sitePackagesRootPath": "/usr/lib/python3/dist-packages",
                        "files": [{"path": f} for f in files],
                    },
                },
            ],
        }
        self.root = str(root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_run(self):
        report = enrich.run(self.sbom, self.root, enrich.Options())
        by = {f["path"]: f for f in report["files"]}
        self.assertEqual(by["/usr/bin/true"]["status"], "distro")
        self.assertEqual(by["/opt/app/app"]["status"], "identified")
        self.assertEqual(by["/opt/app/app"]["components"][0]["name"], "openssl")
        freetype = by["/usr/lib/python3/dist-packages/pillow.libs/libfreetype-57f805ba.so.6.20.6"]
        self.assertEqual((freetype["status"], freetype["components"][0]["method"]), ("package", "embedded-sbom"))
        self.assertEqual(by["/usr/lib/python3/dist-packages/pillow.libs/libmystery-12345678.so.1"]["status"], "unknown")
        names = {(a["name"], a.get("foundBy")) for a in self.sbom["artifacts"]}
        self.assertIn(("openssl", "sbom-enrich/string"), names)
        self.assertIn(("FreeType", "sbom-enrich/embedded-sbom"), names)
        self.assertIn(("anyhow", "sbom-enrich/embedded-sbom"), names)
        openssl = next(a for a in self.sbom["artifacts"] if a["name"] == "openssl")
        self.assertEqual(openssl["cpes"][0]["cpe"], "cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*")
        self.assertEqual(openssl["locations"][0]["path"], "/opt/app/app")

    def test_self_report_and_labels(self):
        probe = Path(self.tmp.name) / "probe.json"
        path = "/usr/lib/python3/dist-packages/pillow.libs/libmystery-12345678.so.1"
        probe.write_text(
            json.dumps(
                [
                    {"name": "mystery", "version": "2.0", "module": "native mystery_version", "files": [path]},
                    {"module": "h5py", "error": "ImportError: x"},
                ]
            )
        )
        comps, errors = selfreport.load(str(probe))
        self.assertEqual(len(errors), 1)
        label = label_component("ffmpeg", "n9.1-10-g918444b930", cpe.Resolver(None))
        label.locations = ["/opt/app/"]
        report = enrich.run(self.sbom, self.root, enrich.Options(self_report=comps, labels=[label]))
        by = {f["path"]: f for f in report["files"]}
        self.assertEqual(by[path]["components"][0]["method"], "self-report")
        self.assertEqual(by[path]["status"], "package")
        ffmpeg = next(a for a in self.sbom["artifacts"] if a["name"] == "ffmpeg")
        self.assertEqual((ffmpeg["version"], ffmpeg["cpes"][0]["cpe"].split(":")[3]), ("9.1", "ffmpeg"))

    def test_self_report_on_distribution_file_is_not_added(self):
        """A distribution library answering for itself (Debian's libexpat: 2.5.0 with backported fixes) stays covered
        by the distribution's data: it must not come back as a generic component at the image's root."""
        comps = [
            selfreport.Component("expat", "2.5.0", "self-report", "native XML_ExpatVersion", locations=["/usr/bin/true"])
        ]
        enrich.run(self.sbom, self.root, enrich.Options(self_report=comps))
        self.assertFalse(any(a["name"] == "expat" for a in self.sbom["artifacts"]))

    def test_already_in_sbom_is_not_added(self):
        self.sbom["artifacts"].append(
            {"name": "anyhow", "version": "1.0.103", "type": "rust-crate", "purl": "pkg:cargo/anyhow@1.0.103"}
        )
        enrich.run(self.sbom, self.root, enrich.Options())
        self.assertEqual(sum(a["name"] == "anyhow" for a in self.sbom["artifacts"]), 1)


class Distro(unittest.TestCase):
    def test_set_distro(self):
        sbom = {"distro": {"id": "debian", "versionID": "13"}}
        set_distro(sbom, "debian:12")
        self.assertEqual((sbom["distro"]["versionID"], sbom["distro"]["versionCodename"]), ("12", "bookworm"))


class Probe(unittest.TestCase):
    def test_recorded_under_both_names(self):
        """dpkg records /lib/x/libexpat.so.1; the probe walks /usr/lib/x/libexpat.so.1: the same recorded file."""
        from sbom_enrich import probe

        self.assertEqual(probe._aliases("/lib/x86_64-linux-gnu/libexpat.so.1"),
                         ("/lib/x86_64-linux-gnu/libexpat.so.1", "/usr/lib/x86_64-linux-gnu/libexpat.so.1"))
        self.assertEqual(probe._aliases("/usr/lib/x/libz.so.1"), ("/usr/lib/x/libz.so.1", "/lib/x/libz.so.1"))
        self.assertEqual(probe._aliases("/opt/x/libz.so.1"), ("/opt/x/libz.so.1",))

    def test_probe_runs_on_this_python(self):
        """probe.py runs where nothing is installed and prints a JSON list."""
        out = subprocess.run(
            ["python3", "-I", "-"], input=selfreport.probe_source(), capture_output=True, text=True, timeout=600
        )
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIsInstance(json.loads(out.stdout), list)


if __name__ == "__main__":
    unittest.main()


class DockerArchive(unittest.TestCase):
    """docker-archive: layers applied in order, whiteouts and opaque folders honoured, compressed layers read."""

    @staticmethod
    def layer(files: dict[str, bytes], compress: bool = False) -> bytes:
        import io
        import tarfile

        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz" if compress else "w") as t:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
        return buf.getvalue()

    def test_layers(self):
        import io
        import tarfile

        from sbom_enrich import rootfs

        layers = [
            self.layer({"usr/bin/a": b"old a", "usr/bin/b": b"b", "opt/x/one": b"1", "opt/x/two": b"2"}),
            self.layer(
                {"usr/bin/a": b"new a", "usr/bin/.wh.b": b"", "opt/x/.wh..wh..opq": b"", "opt/x/three": b"3"},
                compress=True,
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            archive = os.path.join(tmp, "image.tar")
            with tarfile.open(archive, "w") as t:
                for i, data in enumerate(layers):
                    info = tarfile.TarInfo(f"blobs/sha256/{i}")
                    info.size = len(data)
                    t.addfile(info, io.BytesIO(data))
                manifest = json.dumps([{"Layers": ["blobs/sha256/0", "blobs/sha256/1"]}]).encode()
                info = tarfile.TarInfo("manifest.json")
                info.size = len(manifest)
                t.addfile(info, io.BytesIO(manifest))
            got = {}
            for e in rootfs.walk(f"docker-archive:{archive}"):
                with e.content() as f:
                    got[e.path] = f.read()
        self.assertEqual(got, {"/usr/bin/a": b"new a", "/opt/x/three": b"3"})


class Resolve(unittest.TestCase):
    def test_resolve_and_stdout(self):
        import io
        from contextlib import redirect_stdout

        from sbom_enrich.__main__ import main

        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "v.db")
            con = sqlite3.connect(db)
            con.execute("CREATE TABLE cpes (id INTEGER PRIMARY KEY, part TEXT, vendor TEXT, product TEXT)")
            con.execute(
                "CREATE TABLE affected_cpe_handles (id INTEGER PRIMARY KEY, vulnerability_id INTEGER, cpe_id INTEGER)"
            )
            con.execute("INSERT INTO cpes VALUES (1, 'a', 'webmproject', 'libwebp')")
            con.execute("INSERT INTO affected_cpe_handles (vulnerability_id, cpe_id) VALUES (1, 1)")
            con.commit()
            con.close()
            root = os.path.join(tmp, "root")
            os.makedirs(os.path.join(root, "opt"))
            with open(os.path.join(root, "opt/app"), "wb") as f:
                f.write(Path(TRUE).read_bytes() + b" libwebp-1.6.0 ")
            sbom_path = os.path.join(tmp, "sbom.json")
            Path(sbom_path).write_text(json.dumps({"artifacts": []}))
            out = io.StringIO()
            with redirect_stdout(out):
                main(["enrich", sbom_path, root, "--stdout"])
            result = json.loads(out.getvalue())
            self.assertEqual(result["coverage"]["summary"], {"identified": 1})
            [webp] = [a for a in result["sbom"]["artifacts"] if a["name"] == "libwebp"]
            self.assertTrue(webp["cpes"])  # in the table already
            webp["cpes"] = []
            Path(sbom_path).write_text(json.dumps(result["sbom"]))
            main(["resolve", sbom_path, "--grype-db", db])
            [webp] = [a for a in json.loads(Path(sbom_path).read_text())["artifacts"] if a["name"] == "libwebp"]
            self.assertEqual(webp["cpes"][0]["cpe"], "cpe:2.3:a:webmproject:libwebp:1.6.0:*:*:*:*:*:*:*")


class ProjectRules(unittest.TestCase):
    def test_strings(self):
        import io

        got = {
            (c.name, c.version)
            for c in fingerprints.from_content(
                io.BytesIO(
                    b"\x7fELF %s (PostgreSQL) 18.7\x00 FFmpeg version n9.1-10-g918444b930 "
                    b"/tmp/pear/temp/pear-build-defaultuserf4lf8e9se7rtfmAgNIJ/apcu-5.1.28\x00"
                )
            )
        }
        self.assertEqual(got, {("postgresql", "18.7"), ("ffmpeg", "9.1"), ("apcu", "5.1.28")})
        linked = fingerprints.from_content(
            io.BytesIO(b"ImageMagick 7.1.2-35 Q16-HDRI"), ["libMagickWand-7.Q16HDRI.so.10"]
        )
        self.assertEqual(linked, [])

    def test_no_program_folder_inference(self):
        sbom = {
            "artifacts": [
                {
                    "name": "redis",
                    "version": "8.12.1",
                    "type": "binary",
                    "locations": [{"path": "/usr/local/bin/redis-server", "annotations": {"evidence": "primary"}}],
                },
                {
                    "name": "python",
                    "version": "3.13.18",
                    "type": "binary",
                    "locations": [{"path": "/usr/local/bin/python3.13", "annotations": {"evidence": "primary"}}],
                },
            ]
        }
        _, prefixes = enrich.owners(sbom)
        folders = {d for d, _ in prefixes}
        # Redis's modules have versions of their own: a folder says nothing about them
        self.assertNotIn("/usr/local/lib/redis/", folders)
        self.assertEqual(folders, {"/usr/local/lib/python3.13/lib-dynload/"})


class UsrMerge(unittest.TestCase):
    def test_both_names_owned(self):
        sbom = {
            "artifacts": [
                {
                    "name": "gzip",
                    "version": "1.12-1",
                    "type": "deb",
                    "metadata": {"package": "gzip", "files": [{"path": "/bin/gzip"}, {"path": "/usr/lib/x/y.so"}]},
                }
            ]
        }
        owned, _ = enrich.owners(sbom)
        for p in ("/bin/gzip", "/usr/bin/gzip", "/usr/lib/x/y.so", "/lib/x/y.so"):
            self.assertEqual(owned[p][0], "distro", p)
        self.assertEqual(enrich.usrmerge("/opt/x"), ("/opt/x",))
        self.assertEqual(enrich.usrmerge("/usr/local/bin/x"), ("/usr/local/bin/x",))
