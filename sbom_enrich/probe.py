"""Asks the libraries in an image for their versions. Runs INSIDE the image, with the image's own interpreter, in
an isolated container (see selfreport.py): it loads the image's code.

Two ways:
- Python packages: their own version APIs (h5py's HDF5, Pillow's features, lxml's libxml2, ...).
- Native libraries no package manager recorded: each is loaded in a child process, and the version function the
  library exports is called (sodium_version_string, av_version_info, zlibVersion, ...). The function must be
  defined in that file itself, not in a library it loads.

Prints JSON: [{"name", "version", "module", "files": [native files of that library]}, ...] and, per recipe that
could not run, {"module", "error"}. Self-contained and compatible with Python 3.8+: it is copied into the image.
"""

import glob
import json
import os
import re
import sys


def _libs(module, pattern):
    """Native files of the installed distribution that provides module, matching pattern (its own folder and the
    <distribution>.libs folder auditwheel bundles libraries in)."""
    top = module.__name__.split(".")[0]
    base = os.path.dirname(sys.modules[top].__file__)
    root = os.path.dirname(base)
    dirs = [base]
    try:
        from importlib import metadata

        for dist_name in metadata.packages_distributions().get(top, []):
            dist = metadata.distribution(dist_name)
            for f in dist.files or []:
                parts = str(f).split("/")
                if parts[0].endswith(".libs") and os.path.join(root, parts[0]) not in dirs:
                    dirs.append(os.path.join(root, parts[0]))
    except Exception:
        dirs += glob.glob(os.path.join(root, "*" + top + "*.libs"))
    out = []
    for d in dirs:
        for f in glob.glob(os.path.join(d, "**", "*.so*"), recursive=True):
            if re.search(pattern, os.path.basename(f)):
                out.append(os.path.realpath(f))
    return sorted(set(out))


def _blas(module):
    cfg = module.__config__.CONFIG["Build Dependencies"]["blas"]
    name = "openblas" if "openblas" in cfg["name"] else cfg["name"]
    return name, re.match(r"\d+(?:\.\d+)*", cfg["version"]).group(0)


def recipes():
    """(module to import, function(module) -> [(name, version, files)])."""
    return [
        ("h5py", lambda m: [("hdf5", m.version.hdf5_version, _libs(m, r"^libhdf5"))]),
        ("shapely", lambda m: [("geos", m.geos_version_string.split("-")[0], _libs(m, r"^libgeos"))]),
        ("zmq", lambda m: [("libzmq", m.zmq_version(), _libs(m, r"^libzmq"))]),
        ("numpy", lambda m: [(_blas(m)[0], _blas(m)[1], _libs(m, r"openblas"))]),
        ("scipy", lambda m: [(_blas(m)[0], _blas(m)[1], _libs(m, r"openblas"))]),
        (
            "cryptography.hazmat.backends.openssl.backend",
            lambda m: [
                (
                    "openssl",
                    m.backend.openssl_version_text().split()[1],
                    _libs(sys.modules["cryptography"], r"^_rust|^libssl|^libcrypto"),
                )
            ],
        ),
        ("PIL.features", _pillow),
        ("cv2", lambda m: [("opencv", m.__version__, _libs(m, r"^cv2|^libopencv"))]),
        ("av", _pyav),
        (
            "lxml.etree",
            lambda m: [
                ("libxml2", ".".join(map(str, m.LIBXML_VERSION)), _libs(sys.modules["lxml"], r"etree")),
                ("libxslt", ".".join(map(str, m.LIBXSLT_VERSION)), _libs(sys.modules["lxml"], r"etree")),
            ],
        ),
        ("psycopg2", lambda m: [("postgresql", _pg(m.__libpq_version__), _libs(m, r"^libpq|^_psycopg"))]),
    ]


def _pillow(m):
    features = {  # Pillow feature -> (component, its files)
        "freetype2": ("freetype", r"^libfreetype"),
        "littlecms2": ("little cms", r"^liblcms"),
        "webp": ("libwebp", r"^libwebp|^libsharpyuv|^_webp\."),
        "libtiff": ("libtiff", r"^libtiff"),
        "libjpeg_turbo": ("libjpeg-turbo", r"^libjpeg|^libturbojpeg"),
        "zlib": ("zlib", r"^libz[-.]"),
        "harfbuzz": ("harfbuzz", r"^libharfbuzz"),
        "avif": ("libavif", r"^libavif|^_avif\."),
        "libimagequant": ("libimagequant", r"^libimagequant"),
        "raqm": ("raqm", r"^libraqm"),
        "fribidi": ("fribidi", r"^libfribidi"),
    }
    out = []
    for feature, (name, pattern) in features.items():
        try:
            version = m.version(feature)
        except Exception:
            version = None
        if version:
            out.append((name, version, _libs(m, pattern)))
    return out


def _pyav(m):
    out = []
    info = getattr(m, "ffmpeg_version_info", None)
    if info:
        out.append(("ffmpeg", re.sub(r"^n", "", str(info)).split("-")[0], _libs(m, r"^libav|^libsw")))
    return out


def _pg(n):
    return "%d.%d" % (n // 10000, n % 10000) if n >= 100000 else "%d.%d.%d" % (n // 10000, n // 100 % 100, n % 100)


# exported version function -> (component, how to call it, regex whose group 1 is the version)
NATIVE = [
    ("sodium_version_string", "libsodium", "str", r"(\d+\.\d+\.\d+)"),
    ("snd_asoundlib_version", "alsa-lib", "str", r"(\d+\.\d+\.\d+)"),
    ("av_version_info", "ffmpeg", "str", r"^n?(\d+\.\d+(?:\.\d+)?)"),
    ("zlibng_version", "zlib-ng", "str", r"(\d+\.\d+\.\d+)"),
    ("zlibVersion", "zlib", "str", r"^(\d+\.\d+(?:\.\d+)*)"),
    ("zmq_version", "libzmq", "int3", None),
    ("H5get_libversion", "hdf5", "int3", None),
    ("png_access_version_number", "libpng", "png", None),
    ("sqlite3_libversion", "sqlite", "str", r"(\d+\.\d+\.\d+)"),
    ("OpenSSL_version", "openssl", "str0", r"OpenSSL (\d+\.\d+\.\d+[a-z]?)"),
    ("curl_version", "curl", "str", r"libcurl/(\d+\.\d+\.\d+)"),
    ("XML_ExpatVersion", "expat", "str", r"expat_(\d+\.\d+\.\d+)"),
    ("TIFFGetVersion", "libtiff", "str", r"Version (\d+\.\d+\.\d+)"),
    ("WebPGetDecoderVersion", "libwebp", "hex3", None),
    ("lzma_version_string", "xz", "str", r"(\d+\.\d+\.\d+)"),
    ("ZSTD_versionString", "zstd", "str", r"(\d+\.\d+\.\d+)"),
    ("LZ4_versionString", "lz4", "str", r"(\d+\.\d+\.\d+)"),
    ("BrotliDecoderVersion", "brotli", "brotli", None),
    ("opj_version", "openjpeg", "str", r"(\d+\.\d+\.\d+)"),
    ("cmsGetEncodedCMMversion", "little cms", "lcms", None),
    ("hb_version_string", "harfbuzz", "str", r"(\d+\.\d+\.\d+)"),
    ("GEOSversion", "geos", "str", r"(\d+\.\d+\.\d+)"),
    ("avifVersion", "libavif", "str", r"(\d+\.\d+\.\d+)"),
    ("archive_version_string", "libarchive", "str", r"(\d+\.\d+\.\d+)"),
    ("gnutls_check_version", "gnutls", "str0", r"(\d+\.\d+\.\d+)"),
    ("uv_version_string", "libuv", "str", r"(\d+\.\d+\.\d+)"),
    ("event_get_version", "libevent", "str", r"(\d+\.\d+\.\d+)"),
    ("json_c_version", "json-c", "str", r"(\d+\.\d+(?:\.\d+)?)"),
    ("yaml_get_version_string", "libyaml", "str", r"(\d+\.\d+\.\d+)"),
    ("pcap_lib_version", "libpcap", "str", r"libpcap version (\d+\.\d+\.\d+)"),
    ("libssh2_version", "libssh2", "str0", r"(\d+\.\d+\.\d+)"),
    ("hailo_get_library_version", "hailort", "hailo", None),
    ("sqlite3_vec_init", "sqlite-vec", "sqlite-ext", r"v?(\d+\.\d+\.\d+)"),
]
LIBRARY = re.compile(r"\.so(?:\.\d+)*$")
EXTENSION = re.compile(r"\.(?:cpython-|abi3\.|pypy)")
ROOTS = ["/usr", "/opt", "/app", "/srv", "/lib", "/lib64"]
SKIP = ("/usr/share/", "/usr/include/", "/usr/src/")


#: Merged /usr (Debian 12 and later, ...): /lib is a link to /usr/lib, so dpkg may record /lib/x/libexpat.so.1 for
#: the file found at /usr/lib/x/libexpat.so.1, or the other way round (same as enrich.usrmerge).
USRMERGE = ("/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/")


def _aliases(path):
    """The path and its other name under a merged /usr."""
    if path.startswith(USRMERGE):
        return (path, "/usr" + path)
    if path.startswith("/usr/") and path[4:].startswith(USRMERGE):
        return (path, path[4:])
    return (path,)


def _recorded():
    """Files the package manager recorded (dpkg, apk), under both names of a merged /usr: their packages' data
    covers them."""
    out = set()
    for f in glob.glob("/var/lib/dpkg/info/*.list"):
        with open(f, errors="replace") as fh:
            for line in fh:
                out.update(_aliases(line.rstrip("\n")))
    if os.path.exists("/lib/apk/db/installed"):
        d = ""
        with open("/lib/apk/db/installed", errors="replace") as fh:
            for line in fh:
                if line.startswith("F:"):
                    d = "/" + line[2:].strip()
                elif line.startswith("R:"):
                    out.update(_aliases(os.path.join(d, line[2:].strip())))
    return out


def _candidates():
    recorded = _recorded()
    seen = set()
    for root in ROOTS:
        for d, dirs, files in os.walk(root):
            if d.startswith(SKIP):
                dirs[:] = []
                continue
            for name in files:
                path = os.path.join(d, name)
                if not LIBRARY.search(name) or EXTENSION.search(name) or os.path.islink(path):
                    continue
                real = os.path.realpath(path)
                if real in seen or path in recorded or real in recorded:
                    continue
                seen.add(real)
                yield real


def _ask_library(path):
    """In a child process: the versions the library's own exported functions report."""
    import ctypes

    class DlInfo(ctypes.Structure):
        _fields_ = [
            ("fname", ctypes.c_char_p),
            ("fbase", ctypes.c_void_p),
            ("sname", ctypes.c_char_p),
            ("saddr", ctypes.c_void_p),
        ]

    lib = ctypes.CDLL(path, mode=getattr(os, "RTLD_LAZY", 1) | ctypes.RTLD_LOCAL)
    libc = ctypes.CDLL(None)
    out = []
    for symbol, name, kind, pattern in NATIVE:
        try:
            fn = getattr(lib, symbol)
        except AttributeError:
            continue
        info = DlInfo()
        if (
            not libc.dladdr(ctypes.cast(fn, ctypes.c_void_p), ctypes.byref(info))
            or not info.fname
            or os.path.realpath(info.fname.decode()) != path
        ):
            continue  # defined in a library this one loads, not in this one
        version = _call(fn, kind, path)
        if version and pattern:
            m = re.search(pattern, version)
            version = m.group(1) if m else None
        if version:
            out.append({"name": name, "version": version, "module": "native " + symbol, "files": [path]})
    return out


def _call(fn, kind, path):
    import ctypes

    if kind in ("str", "str0"):
        fn.restype = ctypes.c_char_p
        r = fn(0) if kind == "str0" else fn()
        return r.decode(errors="replace") if r else None
    if kind == "int3":
        a, b, c = ctypes.c_uint(), ctypes.c_uint(), ctypes.c_uint()
        fn(ctypes.byref(a), ctypes.byref(b), ctypes.byref(c))
        return "%d.%d.%d" % (a.value, b.value, c.value)
    if kind == "png":
        fn.restype = ctypes.c_uint32
        n = fn()
        return "%d.%d.%d" % (n // 10000, n // 100 % 100, n % 100)
    if kind == "hex3":
        n = fn()
        return "%d.%d.%d" % (n >> 16 & 0xFF, n >> 8 & 0xFF, n & 0xFF)
    if kind == "brotli":
        fn.restype = ctypes.c_uint32
        n = fn()
        return "%d.%d.%d" % (n >> 24, n >> 12 & 0xFFF, n & 0xFFF)
    if kind == "lcms":
        n = fn()
        return "%d.%d" % (n // 1000, n % 1000 // 10) + (".%d" % (n % 10) if n % 10 else "")
    if kind == "hailo":
        v = (ctypes.c_uint32 * 3)()
        return "%d.%d.%d" % tuple(v) if fn(ctypes.byref(v)) == 0 else None
    if kind == "sqlite-ext":
        import sqlite3

        con = sqlite3.connect(":memory:")
        con.enable_load_extension(True)
        con.load_extension(path)
        return con.execute("select vec_version()").fetchone()[0]
    return None


def native():
    """Each library in its own child process, so one that crashes or hangs on loading doesn't stop the others."""
    results = []
    for path in _candidates():
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r)
            try:
                import signal

                signal.alarm(30)
                data = json.dumps(_ask_library(path)).encode()
            except BaseException as e:
                data = json.dumps(
                    [{"module": "native " + path, "error": "%s: %s" % (type(e).__name__, str(e)[:200])}]
                ).encode()
            with os.fdopen(w, "wb") as fh:
                fh.write(data)
            os._exit(0)
        os.close(w)
        with os.fdopen(r, "rb") as fh:
            data = fh.read()
        os.waitpid(pid, 0)
        try:
            results += [
                x for x in json.loads(data) if "error" not in x or "cannot open shared object" not in x["error"]
            ]
        except ValueError:
            results.append({"module": "native " + path, "error": "the library crashed the process when loaded"})
    return results


def main():
    import importlib
    import importlib.util

    results = native()
    for module_name, recipe in recipes():
        try:
            spec = importlib.util.find_spec(module_name.split(".")[0])
        except (ImportError, ValueError):
            spec = None
        if spec is None:
            continue
        try:
            module = importlib.import_module(module_name)
            for name, version, files in recipe(module):
                if version:
                    results.append({"name": name, "version": str(version), "module": module_name, "files": files})
        except Exception as e:  # a recipe that doesn't fit this version of the package: reported, not fatal
            results.append({"module": module_name, "error": "%s: %s" % (type(e).__name__, str(e)[:200])})
    json.dump(results, sys.stdout, indent=1)


if __name__ == "__main__":
    main()
