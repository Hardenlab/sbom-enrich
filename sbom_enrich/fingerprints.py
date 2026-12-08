"""Last resort, for files nothing else names: the version a program or library writes into its own file.

Each rule is anchored on text the library itself prints (its version banner), so a match is specific; but a rule is
needed per library, and a library that writes no version can't be found this way. Anything found here says so in
its evidence.
"""

import re

from .sbom import Component

# (component, NVD vendor:product or "", a literal anchor, a regex whose group 1 is the version). The anchor is
# searched first (fast); the regex runs only on the bytes around it.
_STRINGS = [
    (
        "openssl",
        "openssl:openssl",
        b"OpenSSL ",
        rb"OpenSSL (\d+\.\d+\.\d+[a-z]{0,2})(?:-fips|-dev)?  ?\d{1,2} [A-Z][a-z]{2} \d{4}",
    ),
    ("curl", "haxx:curl", b"libcurl/", rb"libcurl/(\d+\.\d+\.\d+)"),
    ("libpng", "libpng:libpng", b"libpng version ", rb"libpng version (\d+\.\d+\.\d+)"),
    ("expat", "libexpat_project:libexpat", b"expat_", rb"expat_(\d+\.\d+\.\d+)"),
    ("zlib", "zlib:zlib", b"flate ", rb"(?:de|in)flate (\d+\.\d+(?:\.\d+){0,2}) Copyright"),
    (
        "libjpeg-turbo",
        "libjpeg-turbo:libjpeg-turbo",
        b"libjpeg-turbo version",
        rb"libjpeg-turbo version (\d+\.\d+\.\d+)",
    ),
    ("libtiff", "libtiff:libtiff", b"LIBTIFF, Version", rb"LIBTIFF, Version (\d+\.\d+\.\d+)"),
    ("kerberos", "mit:kerberos_5", b"KRB5_BRAND: krb5-", rb"KRB5_BRAND: krb5-(\d+\.\d+(?:\.\d+)?)"),
    ("geos", "osgeo:geos", b"-CAPI-", rb"(\d+\.\d+\.\d+)-CAPI-\d"),
    ("openblas", "openblas_project:openblas", b"OpenBLAS ", rb"OpenBLAS (\d+\.\d+\.\d+)"),
    ("libusb", "libusb:libusb", b"libusb-1.0.", rb"libusb-(1\.0\.\d+)"),
    ("hdf5", "hdfgroup:hdf5", b"HDF5 library version", rb"HDF5 library version: (\d+\.\d+\.\d+)"),
    ("libwebp", "webmproject:libwebp", b"libwebp", rb"libwebp(?:mux|demux)?[ -]v?(\d+\.\d+\.\d+)"),
    ("freetype", "freetype:freetype", b"FreeType ", rb"FreeType (?:version )?(\d+\.\d+\.\d+)"),
    ("llvm", "llvm:llvm", b"LLVM version ", rb"LLVM version (\d+\.\d+\.\d+)"),
    ("libaec", "", b"libaec-v", rb"libaec-v(\d+\.\d+\.\d+)"),
    ("onednn", "", b"oneDNN-", rb"oneDNN-(\d+\.\d+\.\d+)"),
    ("sqlite", "sqlite:sqlite", b"SQLite version ", rb"SQLite version (3\.\d+\.\d+)"),
    ("libsodium", "", b"libsodium", rb"libsodium[ -/]v?(1\.0\.\d+)"),
    ("postgresql", "postgresql:postgresql", b"(PostgreSQL) ", rb"\(PostgreSQL\) (\d+(?:\.\d+)?)"),
    ("ffmpeg", "ffmpeg:ffmpeg", b"FFmpeg version ", rb"FFmpeg version n?(\d+\.\d+(?:\.\d+)?)"),
    ("imagemagick", "imagemagick:imagemagick", b"ImageMagick ", rb"ImageMagick (\d+\.\d+\.\d+-\d+) Q\d+"),
]
STRINGS = [(n, c, a, re.compile(r)) for n, c, a, r in _STRINGS]
WINDOW = 160  # bytes on each side of an anchor the regex sees
MAX_READ = 1024 * 1024 * 1024

# slashpackage (skarnet's s6 family): /package/<category>/<name>-<version>/
SLASHPACKAGE_RE = re.compile(r"^/package/[a-z]+/([a-z0-9-]+?)-(\d+(?:\.\d+)+)/")


def from_name(path: str) -> list[Component]:
    """Components named by the file's path: skarnet's slashpackage layout installs each program in a folder named
    after it and its version (/package/admin/s6-2.13.2.0/)."""
    m = SLASHPACKAGE_RE.match(path)
    if not m:
        return []
    return [Component(m.group(1), m.group(2), "path", f"path /package/.../{m.group(1)}-{m.group(2)}/")]


# A program that loads a library dynamically keeps the version it was compiled against as text (nginx: "built with
# OpenSSL 3.5.10"); the code is in the library, which its own package covers. A string is taken for a copy inside the
# file only when the file doesn't load the library. Component -> library names (DT_NEEDED prefixes).
LINKED = {
    "openssl": ("libssl.", "libcrypto."),
    "curl": ("libcurl.", "libcurl-"),
    "libpng": ("libpng",),
    "zlib": ("libz.",),
    "expat": ("libexpat.",),
    "libjpeg-turbo": ("libjpeg.", "libturbojpeg."),
    "libtiff": ("libtiff.",),
    "kerberos": ("libkrb5.", "libgssapi_krb5."),
    "geos": ("libgeos",),
    "openblas": ("libopenblas",),
    "libusb": ("libusb-1.0.",),
    "hdf5": ("libhdf5",),
    "libwebp": ("libwebp.",),
    "freetype": ("libfreetype.",),
    "llvm": ("libLLVM",),
    "sqlite": ("libsqlite3.",),
    "libsodium": ("libsodium.",),
    "imagemagick": ("libMagickCore", "libMagickWand"),
}
# PHP extensions built with pecl keep their build folder, named <extension>-<version>, in their debug information
PECL = re.compile(rb"/pear-build-[A-Za-z0-9]+/([a-z][a-z0-9_]*)-(\d+\.\d+\.\d+(?:RC\d+)?)")


def from_content(f, needed: list[str] = ()) -> list[Component]:
    """Components named by version strings inside the file (read up to MAX_READ bytes), except the libraries the
    file loads dynamically."""
    f.seek(0)
    data = f.read(MAX_READ)
    out, seen = [], set()
    for name, vp, anchor, regex in STRINGS:
        if any(n.startswith(LINKED.get(name, ())) for n in needed):
            continue
        at = data.find(anchor)
        while at != -1:
            m = regex.search(data, max(0, at - WINDOW), at + len(anchor) + WINDOW)
            if m:
                if (name, m.group(1)) not in seen:
                    seen.add((name, m.group(1)))
                    text = m.group(0)[:60].decode(errors="replace")
                    out.append(Component(name, m.group(1).decode(), "string", f"string {text!r}", vendor_product=vp))
                break  # one version per component and file
            at = data.find(anchor, at + 1)
    m = PECL.search(data)
    if m:
        name, version = m.group(1).decode(), m.group(2).decode()
        out.append(
            Component(name, version, "string", f"PECL build folder {name}-{version}", purl=f"pkg:pecl/{name}@{version}")
        )
    return out
