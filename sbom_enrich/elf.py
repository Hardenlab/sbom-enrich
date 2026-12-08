"""What an ELF file says about itself: its build ID, the package note some distributions embed, the compiler.

Only the section headers and a few small sections are read, never the whole file.

- Build ID (`.note.gnu.build-id`): a hash the linker writes into almost every binary. Distributions publish their
  builds' IDs (debuginfod), so the ID names the exact package a file came from even when it was copied out of it.
- Package note (`.note.package`, https://systemd.io/ELF_PACKAGE_METADATA/): JSON with the package's type, name and
  version, written by the build of Fedora, Debian (part of the archive) and others.
"""

import json
import struct
from dataclasses import dataclass, field

MAGIC = b"\x7fELF"
_WANTED = {".note.gnu.build-id", ".note.package", ".comment"}
_MAX_SECTION = 1 << 16


@dataclass
class ElfInfo:
    build_id: str = ""
    package: dict = field(default_factory=dict)  # the package note, parsed
    comment: list[str] = field(default_factory=list)  # compilers, e.g. "GCC: (Debian 14.2.0-19) 14.2.0"
    needed: list[str] = field(default_factory=list)  # the libraries it loads (DT_NEEDED), e.g. "libssl.so.3"


def parse(f) -> ElfInfo | None:
    """ElfInfo of a seekable binary file object positioned anywhere, or None if it is not a readable ELF file."""
    try:
        f.seek(0)
        h = f.read(64)
        if len(h) < 64 or h[:4] != MAGIC:
            return None
        is64, little = h[4] == 2, h[5] == 1
        e = "<" if little else ">"
        if is64:
            shoff = struct.unpack_from(e + "Q", h, 0x28)[0]
            shentsize, shnum, shstrndx = struct.unpack_from(e + "HHH", h, 0x3A)
            sh_fmt, off_i, size_i, dyn_fmt = e + "IIQQQQIIQQ", 4, 5, e + "qQ"
        else:
            shoff = struct.unpack_from(e + "I", h, 0x20)[0]
            shentsize, shnum, shstrndx = struct.unpack_from(e + "HHH", h, 0x2E)
            sh_fmt, off_i, size_i, dyn_fmt = e + "IIIIIIIIII", 4, 5, e + "iI"
        if not shoff or not shnum or shstrndx >= shnum or shentsize < struct.calcsize(sh_fmt) or shnum > 65535:
            return ElfInfo()
        f.seek(shoff)
        raw = f.read(shentsize * shnum)
        if len(raw) < shentsize * shnum:
            return ElfInfo()
        secs = [struct.unpack_from(sh_fmt, raw, i * shentsize) for i in range(shnum)]
        strtab = secs[shstrndx]
        f.seek(strtab[off_i])
        names = f.read(min(strtab[size_i], _MAX_SECTION))
        info = ElfInfo()
        for s in secs:
            if s[1] == SHT_DYNAMIC and s[6] < len(secs):
                info.needed = _needed(f, s, secs[s[6]], off_i, size_i, dyn_fmt)
            end = names.find(b"\0", s[0])
            name = names[s[0] : end if end != -1 else None].decode(errors="replace")
            if name not in _WANTED:
                continue
            f.seek(s[off_i])
            data = f.read(min(s[size_i], _MAX_SECTION))
            if name == ".comment":
                info.comment = sorted({c.decode(errors="replace") for c in data.split(b"\0") if c})
            else:
                for note_name, desc in _notes(data, e):
                    if name == ".note.gnu.build-id" and note_name == b"GNU":
                        info.build_id = desc.hex()
                    elif name == ".note.package" and note_name == b"FDO":
                        try:
                            info.package = json.loads(desc.rstrip(b"\0"))
                        except ValueError:
                            pass
        return info
    except (OSError, struct.error, ValueError, IndexError):
        return None


SHT_DYNAMIC = 6
DT_NEEDED = 1


def _needed(f, dynamic, dynstr, off_i: int, size_i: int, fmt: str) -> list[str]:
    f.seek(dynamic[off_i])
    data = f.read(min(dynamic[size_i], _MAX_SECTION))
    f.seek(dynstr[off_i])
    strings = f.read(min(dynstr[size_i], _MAX_SECTION * 16))
    out, step = [], struct.calcsize(fmt)
    for at in range(0, len(data) - step + 1, step):
        tag, val = struct.unpack_from(fmt, data, at)
        if tag == 0:
            break
        if tag == DT_NEEDED and val < len(strings):
            end = strings.find(b"\0", val)
            out.append(strings[val : end if end != -1 else None].decode(errors="replace"))
    return out


def _notes(data: bytes, e: str):
    """(name, descriptor) of each note in a note section."""
    at = 0
    while at + 12 <= len(data):
        namesz, descsz, _type = struct.unpack_from(e + "III", data, at)
        at += 12
        name = data[at : at + namesz].rstrip(b"\0")
        at += (namesz + 3) & ~3
        desc = data[at : at + descsz]
        at += (descsz + 3) & ~3
        yield name, desc
