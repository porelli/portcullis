#!/usr/bin/env python3
"""rust-image-files.py <save.tar> <binary> <uid:gid> [<extra path>[=<mode>]...]

The file half of rust-image-check.sh, on `docker save` output (the image's
own layers, so none of the files Docker adds to a container): the image
holds exactly <binary>, its parent directories and the extra paths; no
whiteout, device, link or setuid / setgid entry — but one exception: an
extra path given as `<path>=2750` (octal) must be a directory of exactly
that mode, and it alone may carry the setgid bit (wg's /data: its files
take the group from it); setuid never passes; <binary> is a regular
file owned by root that the runtime <uid:gid> can't write; it is a static
64-bit ELF (no interpreter) with a non-executable stack and full RELRO
(a PT_GNU_RELRO segment and BIND_NOW, so the GOT is read-only before
main). Stdlib only; tests/test_rust_image_files.py proves every rule fails
on a bad archive.

rust-image-files.py <save.tar> <binary> none [--also <binary>]... [--data <file>]...

Runtime `none` is for an image that is never run, only `docker create`d
and copied from (hostcare): it holds exactly the binaries and data files
given (and their parent directories), no /data or other extra path and no
USER to hold them against; each binary is a regular file 0:0 of mode 0555
and passes the same ELF checks; each data file (hostcare's packages) is a
regular file 0:0 of mode 0444, non-empty, and never an ELF.
"""

import io
import json
import struct
import sys
import tarfile


def fail(msg):
    sys.exit(f"FAIL: {msg}")


def layers(save_path):
    """The image's layer tars, bottom first (docker save's manifest.json)."""
    with tarfile.open(save_path) as save:
        manifest = json.load(save.extractfile("manifest.json"))
        if len(manifest) != 1:
            fail(f"{save_path}: {len(manifest)} images in the archive, want 1")
        for name in manifest[0]["Layers"]:
            yield save.extractfile(name).read()


def merged(save_path, setgid_dirs=frozenset()):
    """path -> TarInfo of the image's filesystem (upper layers win). Only
    the directories in setgid_dirs may carry the setgid bit."""
    files = {}
    for blob in layers(save_path):
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as layer:
            for m in layer.getmembers():
                name = m.name.removeprefix("./").rstrip("/")
                base = name.rsplit("/", 1)[-1]
                if base.startswith(".wh."):
                    fail(f"whiteout {name} in a layer (a file was deleted, not left out)")
                if not name:
                    continue
                if not (m.isfile() or m.isdir()):
                    fail(f"{name} is not a plain file or directory (type {m.type!r})")
                special = m.mode & 0o6000
                if special and not (special == 0o2000 and m.isdir() and name in setgid_dirs):
                    fail(f"{name} has setuid / setgid bits ({m.mode:o})")
                data = layer.extractfile(m).read() if m.isfile() else b""
                files[name] = (m, data)
    return files


def check_elf(binary, elf):
    if len(elf) < 64 or elf[:4] != b"\x7fELF" or elf[4] != 2 or elf[5] != 1:
        fail(f"{binary} is not a 64-bit little-endian ELF")
    (e_phoff,) = struct.unpack_from("<Q", elf, 0x20)
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 0x36)
    PT_DYNAMIC, PT_INTERP, PT_GNU_STACK, PT_GNU_RELRO, PF_X = 2, 3, 0x6474E551, 0x6474E552, 1
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + 56 > len(elf):
            fail(f"{binary}: program header {i} past the end of the file")
        p_type, p_flags, p_offset = struct.unpack_from("<IIQ", elf, off)
        (p_filesz,) = struct.unpack_from("<Q", elf, off + 32)
        segs.append((p_type, p_flags, p_offset, p_filesz))
    types = {s[0] for s in segs}
    if PT_INTERP in types:
        fail(f"{binary} has an interpreter (dynamically linked)")
    stacks = [s for s in segs if s[0] == PT_GNU_STACK]
    if not stacks or any(s[1] & PF_X for s in stacks):
        fail(f"{binary} has an executable (or unmarked) stack")
    if PT_GNU_RELRO not in types:
        fail(f"{binary} has no RELRO segment")
    # Full RELRO: the dynamic section asks for every relocation at start
    # (DT_BIND_NOW, DT_FLAGS & DF_BIND_NOW or DT_FLAGS_1 & DF_1_NOW). A
    # static-pie binary still has one (its self-relocation).
    dyn = [s for s in segs if s[0] == PT_DYNAMIC]
    if not dyn:
        fail(f"{binary} has no dynamic section: can't tell full RELRO (static-pie expected)")
    _, _, off, size = dyn[0]
    if off + size > len(elf):
        fail(f"{binary}: dynamic section past the end of the file")
    DT_NULL, DT_BIND_NOW, DT_FLAGS, DT_FLAGS_1 = 0, 24, 30, 0x6FFFFFFB
    DF_BIND_NOW, DF_1_NOW = 0x8, 0x1
    now = False
    for i in range(size // 16):
        tag, val = struct.unpack_from("<qQ", elf, off + i * 16)
        if tag == DT_NULL:
            break
        if tag == DT_BIND_NOW or (tag == DT_FLAGS and val & DF_BIND_NOW) or (tag == DT_FLAGS_1 and val & DF_1_NOW):
            now = True
    if not now:
        fail(f"{binary} has partial RELRO only (no BIND_NOW)")


USAGE = """usage: rust-image-files.py <save.tar> <binary> <uid:gid> [<extra path>[=<mode>]...]
       rust-image-files.py <save.tar> <binary> none [--also <binary>]... [--data <file>]..."""


def parents(paths):
    """The paths and every directory above them."""
    allowed = set()
    for p in paths:
        parts = p.split("/")
        for i in range(1, len(parts) + 1):
            allowed.add("/".join(parts[:i]))
    return allowed


def only(files, paths):
    """files holds every one of paths, and nothing but them and their parents."""
    unexpected = sorted(set(files) - parents(paths))
    if unexpected:
        fail(f"unexpected files in the image: {unexpected[:20]}")
    missing = sorted(p for p in paths if p not in files)
    if missing:
        fail(f"missing from the image: {missing}")


def never_run(save, binaries, data=()):
    files = merged(save)
    only(files, list(binaries) + list(data))
    for path in data:
        m, content = files[path]
        if not m.isfile():
            fail(f"{path} is not a regular file")
        if (m.uid, m.gid, m.mode & 0o7777) != (0, 0, 0o444):
            fail(f"{path} is {m.uid}:{m.gid} {m.mode & 0o7777:o}, want 0:0 444")
        if not content:
            fail(f"{path} is empty")
        if content[:4] == b"\x7fELF":
            fail(f"{path} is an ELF (a data file must not be executable code)")
    for binary in binaries:
        m, elf = files[binary]
        if not m.isfile():
            fail(f"{binary} is not a regular file")
        if (m.uid, m.gid, m.mode & 0o7777) != (0, 0, 0o555):
            fail(f"{binary} is {m.uid}:{m.gid} {m.mode & 0o7777:o}, want 0:0 555")
        check_elf(binary, elf)
    print(
        f"{', '.join(binaries)}: root-owned 555, static ELF, non-executable stack, full RELRO; "
        + (f"{', '.join(data)}: root-owned 444; " if data else "")
        + f"image files: {sorted(files)}"
    )


def main(argv):
    if len(argv) < 4:
        sys.exit(USAGE)
    save, binary, runtime = argv[1], argv[2].lstrip("/"), argv[3]
    if runtime == "none":
        rest = argv[4:]
        flags, paths = rest[0::2], rest[1::2]
        if len(rest) % 2 or any(f not in ("--also", "--data") for f in flags) or any("=" in p for p in paths):
            sys.exit(USAGE)
        also = [p.lstrip("/") for f, p in zip(flags, paths) if f == "--also"]
        data = [p.lstrip("/") for f, p in zip(flags, paths) if f == "--data"]
        never_run(save, [binary] + also, data)
        return
    uid, gid = (int(x) for x in runtime.split(":"))
    extra, modes = [], {}
    for arg in argv[4:]:
        path, sep, mode = arg.partition("=")
        path = path.lstrip("/")
        extra.append(path)
        if sep:
            if mode != "2750":
                sys.exit(f"rust-image-files.py: {arg}: the only expected mode is 2750 (a setgid data dir)")
            modes[path] = 0o2750
    files = merged(save, frozenset(modes))
    only(files, [binary] + extra)
    for path, want in modes.items():
        m = files[path][0]
        if not m.isdir() or m.mode & 0o7777 != want:
            fail(f"{path} is {'a directory' if m.isdir() else 'not a directory'} of mode {m.mode & 0o7777:o}, want a directory of {want:o}")
    m, elf = files[binary]
    if not m.isfile():
        fail(f"{binary} is not a regular file")
    if m.uid != 0 or m.gid != 0:
        fail(f"{binary} is owned by {m.uid}:{m.gid}, want 0:0")
    writable = (m.mode & 0o200 and m.uid == uid) or (m.mode & 0o020 and m.gid == gid) or m.mode & 0o002
    if writable or m.mode & 0o022:
        fail(f"{binary} mode {m.mode:o}: writable by group / others or the runtime {runtime}")
    if not m.mode & 0o001:
        fail(f"{binary} mode {m.mode:o}: not executable by the runtime {runtime}")
    check_elf(binary, elf)
    print(
        f"{binary}: root-owned {m.mode:o}, static ELF, non-executable stack, full RELRO; "
        f"image files: {sorted(files)}"
    )


if __name__ == "__main__":
    main(sys.argv)
