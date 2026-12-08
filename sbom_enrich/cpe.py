"""NVD vendor:product for a component's name, so Grype can match it.

A name alone is not enough: NVD files libwebp under webmproject:libwebp and Little CMS under littlecms:little_cms,
and a guess like libwebp:libwebp matches nothing. Grype's own database lists every vendor:product its CPE data
uses; the name is looked up there (with a few spellings), and the vendor with the most advisories wins. A small
table covers names that don't match any spelling. Without the database, only the table is used.
"""

import re
import sqlite3

#: name (lower case) -> vendor:product, where the database lookup can't find it from the name alone or picks the
#: wrong one.
KNOWN = {
    "ffmpeg": "ffmpeg:ffmpeg",
    "node": "nodejs:node.js",
    "nodejs": "nodejs:node.js",
    "python": "python:python",
    "cpython": "python:python",
    "nginx": "f5:nginx",
    "curl": "haxx:curl",
    "libcurl": "haxx:libcurl",
    "go": "golang:go",
    "libjpeg-turbo": "libjpeg-turbo:libjpeg-turbo",
    "libjpeg / libjpeg-turbo": "libjpeg-turbo:libjpeg-turbo",
    "little cms": "littlecms:little_cms",
    "little cms 2": "littlecms:little_cms",
    "lcms2": "littlecms:little_cms",
    "expat": "libexpat_project:libexpat",
    "libexpat": "libexpat_project:libexpat",
    "kerberos": "mit:kerberos_5",
    "krb5": "mit:kerberos_5",
    "xz": "tukaani:xz",
    "liblzma": "tukaani:xz",
    "zstd": "facebook:zstandard",
    "libzstd": "facebook:zstandard",
    "lz4": "lz4_project:lz4",
    "brotli": "google:brotli",
    "openjpeg": "uclouvain:openjpeg",
    "openblas": "openblas_project:openblas",
    "hdf5": "hdfgroup:hdf5",
    "geos": "osgeo:geos",
    "libzmq": "zeromq:libzmq",
    "zeromq": "zeromq:libzmq",
    "libusb": "libusb:libusb",
    "elfutils": "elfutils_project:elfutils",
    "libxcb": "x:libxcb",
    "llvm": "llvm:llvm",
    "sqlite": "sqlite:sqlite",
}


def spellings(name: str) -> list[str]:
    """Product names to try for a component name: "Little CMS 2" -> little_cms_2, little_cms, littlecms, ..."""
    n = name.strip().lower()
    out: list[str] = []
    for part in [n, *(p.strip() for p in n.split("/"))]:
        base = re.sub(r"[\s_-]*\d+$", "", part)  # "little cms 2" -> "little cms"
        for x in (part, base):
            out += [x, x.replace(" ", "_"), x.replace(" ", "-"), x.replace(" ", ""), x.replace("-", "_")]
            if x.startswith("lib"):
                out.append(x[3:])
            else:
                out.append("lib" + x)
    seen, result = set(), []
    for x in out:
        if x and x not in seen:
            seen.add(x)
            result.append(x)
    return result


class Resolver:
    def __init__(self, grype_db: str | None = None):
        self._db = sqlite3.connect(f"file:{grype_db}?mode=ro", uri=True) if grype_db else None
        self._cache: dict[str, str | None] = {}

    def close(self) -> None:
        if self._db is not None:
            self._db.close()
            self._db = None

    def __enter__(self) -> "Resolver":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def vendor_product(self, name: str) -> str | None:
        """vendor:product for a name, or None when no advisory has ever been filed under any of its spellings."""
        if name not in self._cache:
            self._cache[name] = self._lookup(name)
        return self._cache[name]

    def _lookup(self, name: str) -> str | None:
        n = name.strip().lower()
        if n in KNOWN:
            return KNOWN[n]
        if self._db is None:
            return None
        for spelling in spellings(name):
            row = self._db.execute(
                "SELECT vendor, product, COUNT(*) AS n FROM cpes JOIN affected_cpe_handles a ON a.cpe_id = cpes.id "
                "WHERE product = ? AND part = 'a' GROUP BY vendor, product ORDER BY n DESC LIMIT 1",
                (spelling,),
            ).fetchone()
            if row:
                return f"{row[0]}:{row[1]}"
        return None


def cpe(vendor_product: str, version: str) -> str:
    vendor, product = vendor_product.split(":", 1)
    return f"cpe:2.3:a:{_escape(vendor)}:{_escape(product)}:{_escape(version)}:*:*:*:*:*:*:*"


def _escape(s: str) -> str:
    return re.sub(r"([^A-Za-z0-9._\-~])", r"\\\1", s)
