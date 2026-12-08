# sbom-enrich

A vulnerability scanner checks what the SBOM lists, and an SBOM from Syft lists what package managers recorded:
Debian's packages, pip's packages, Go modules. Native code that arrived some other way is invisible, for example:

- libraries bundled inside Python wheels (Pillow's libwebp, h5py's HDF5);
- libraries linked statically into another library (TensorFlow's curl and SQLite, lxml's libxml2);
- programs downloaded or compiled from source (FFmpeg, s6).

sbom-enrich reads every ELF file of an image and identifies what no package record covers. It adds each component to
the SBOM with a CPE or package URL, so Grype checks it like any other. It also writes a coverage report that lists
every native file, how it is covered, and which files nothing identifies.

## Methods, most authoritative first

| Method | What it reads | Example |
|---|---|---|
| `build` | an SBOM the image's own build wrote in `/usr/share/sbom/` | FFmpeg 9.1 for `/usr/lib/ffmpeg/` |
| `embedded-sbom` | SBOMs shipped inside packages (PEP 770 in wheels) | Pillow lists FreeType 2.14.3, libtiff 4.7.2, ... |
| `package-note` | the ELF package note (`.note.package`) | a Debian library copied out of its package |
| `debuginfod` | the build ID, looked up on public debuginfod servers (opt-in) | `zlib1g 1.3.dfsg+really1.3.1-1+deb13u1` |
| `self-report` | the library's own version function, called in an isolated container (opt-in) | `sodium_version_string()` → 1.0.20 |
| `path`, `string` | a slashpackage folder, or the version text the file itself carries (last resort) | `OpenSSL 3.6.5 1 Jul 2026` inside FFmpeg |

Only evidence counts: a version is taken from what a producer declared or what the file itself says, never
inferred from a file name, a folder or a neighbouring library. What has no such evidence is reported as not
identified. Two rules make the result usable rather than noisy:

- **The right CPE.** A component name is resolved to NVD's vendor:product from Grype's own database. NVD files
  libwebp under webmproject:libwebp, and a guessed libwebp:libwebp matches nothing.
- **No false copies.** A program that loads a library dynamically keeps the version it was compiled against as text
  (nginx: "built with OpenSSL 3.5.10"). A version string counts only when the file doesn't load that library.

`fixed-elsewhere` turns Debian's security tracker into false positives. It covers packages rebuilt from a newer
Debian release, which Grype checks against the older release's data. A package at the version its own release
ships keeps that release's verdict.

## Use

Standard library only, Python 3.11 or newer.

```sh
# Syft's SBOM of the image, then the image's file system on stdin
syft scan docker-archive:image.tar -o syft-json > sbom.json
docker export "$(docker create image)" | sbom-enrich enrich sbom.json - \
  --grype-db ~/.cache/grype/db/6/vulnerability.db --coverage coverage.json \
  [--online --cache-dir cache/] [--self-report self-report.json]
grype sbom:sbom.json

# versions the libraries report, asked in a container that can't do harm (run only images you build or trust)
sbom-enrich probe | docker run --rm -i --network none --user 65534:65534 --read-only --tmpfs /tmp \
  -e HOME=/tmp --memory 4g --entrypoint python3 image -I - > self-report.json

# findings on packages rebuilt from a newer Debian release that already include the fix
sbom-enrich fixed-elsewhere grype.json --cache-dir cache/ > fixed.json
```

## Limits

- **ELF (Linux) only.** Java, .NET and JavaScript are left to Syft's own catalogers.
- **A library that writes no version anywhere stays unknown.** That is a library without an SBOM, a version
  function or a version banner, for example GCC's runtime libraries in wheels, which are stripped. The coverage
  report lists such files instead of passing over them.
- **`self-report` runs the image's code.** Use it only on images you build or trust, and only in the isolated
  container shown above.
- **`--online` sends build IDs to debuginfod and downloads Debian's indexes.** A build ID identifies a binary,
  not you.
