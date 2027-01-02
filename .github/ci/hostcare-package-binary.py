#!/usr/bin/env python3
"""hostcare-package-binary.py <package.deb|package.rpm> <out file>

Writes the package's /usr/libexec/portcullis/hostcare to <out file> and
prints "<name> <architecture>" (the .deb's control Package / Architecture,
the .rpm header's NAME / ARCH), read with the standard library alone (no
dpkg-deb, rpm2cpio or cpio needed, so the check can't be skipped for a
missing tool), for .github/ci/hostcare-image.sh to compare with the image's
/hostcare-linux-<arch>. Fails (exit 1) on anything it doesn't understand:
not an ar / rpm file, a .deb without an xz or gzip control.tar / data.tar,
an rpm payload that isn't xz / gzip cpio "newc", no such file, or the file
more than once. Nothing is executed or written but <out file>.
Tests: tests/test_hostcare_package_binary.py.
"""

import gzip
import io
import lzma
import struct
import sys
import tarfile

WANT = "usr/libexec/portcullis/hostcare"


def fail(msg):
    sys.exit(f"hostcare-package-binary: {msg}")


def norm(name):
    while name.startswith("./"):
        name = name[2:]
    return name.lstrip("/")


def unpack(name, body):
    if name.endswith(".tar.xz"):
        return lzma.decompress(body)
    if name.endswith(".tar.gz"):
        return gzip.decompress(body)
    fail(f"unsupported {name}")


def tar_file(data, want):
    found = None
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as t:
        for m in t.getmembers():
            if norm(m.name) == want:
                if found is not None:
                    fail(f"{want} twice")
                if not m.isfile():
                    fail(f"{want} isn't a regular file")
                found = t.extractfile(m).read()
    if found is None:
        fail(f"no {want}")
    return found


def deb_binary(blob):
    if blob[:8] != b"!<arch>\n":
        fail("not an ar archive")
    off, members = 8, {}
    while off + 60 <= len(blob):
        hdr = blob[off : off + 60]
        if hdr[58:60] != b"`\n":
            fail(f"bad ar member header at {off}")
        name = hdr[0:16].decode("ascii", "replace").strip().rstrip("/")
        size = int(hdr[48:58].decode("ascii").strip())
        body = blob[off + 60 : off + 60 + size]
        if len(body) != size:
            fail(f"ar member {name} is cut short")
        for kind in ("control.tar", "data.tar"):
            if name.startswith(kind):
                if kind in members:
                    fail(f"two {kind} members")
                members[kind] = unpack(name, body)
        off += 60 + size + (size % 2)
    for kind in ("control.tar", "data.tar"):
        if kind not in members:
            fail(f"no {kind} member")
    fields = {}
    for line in tar_file(members["control.tar"], "control").decode("utf-8").splitlines():
        if line[:1] not in ("", " ", "\t") and ":" in line:
            k, v = line.split(":", 1)
            fields[k] = v.strip()
    return tar_file(members["data.tar"], WANT), fields.get("Package", ""), fields.get("Architecture", "")


def rpm_header(blob, off, pad):
    """(end offset, {tag: string}) of the header at off (string tags only)."""
    if blob[off : off + 4] != b"\x8e\xad\xe8\x01":
        fail(f"no rpm header magic at {off}")
    nindex, hsize = struct.unpack(">II", blob[off + 8 : off + 16])
    store = off + 16 + nindex * 16
    end = store + hsize
    if end > len(blob):
        fail("rpm header past the end of the file")
    strings = {}
    for i in range(nindex):
        tag, typ, doff, _count = struct.unpack(">IIII", blob[off + 16 + i * 16 : off + 32 + i * 16])
        if typ == 6:  # RPM_STRING_TYPE
            start = store + doff
            stop = blob.find(b"\x00", start, end)
            if stop < 0:
                fail(f"rpm tag {tag} isn't terminated")
            strings[tag] = blob[start:stop].decode("utf-8", "replace")
    if pad:
        end += (8 - end % 8) % 8
    return end, strings


def rpm_binary(blob):
    if blob[:4] != b"\xed\xab\xee\xdb":
        fail("not an rpm (lead magic)")
    off, _ = rpm_header(blob, 96, pad=True)  # the signature header
    off, tags = rpm_header(blob, off, pad=False)  # the main header
    payload = blob[off:]
    if payload[:6] == b"\xfd7zXZ\x00":
        cpio = lzma.decompress(payload)
    elif payload[:2] == b"\x1f\x8b":
        cpio = gzip.decompress(payload)
    else:
        fail("the rpm payload is neither xz nor gzip")
    pos, found = 0, None
    while True:
        if cpio[pos : pos + 6] != b"070701":
            fail(f"not a cpio newc entry at {pos}")
        fields = [int(cpio[pos + 6 + 8 * i : pos + 14 + 8 * i], 16) for i in range(13)]
        mode, filesize, namesize = fields[1], fields[6], fields[11]
        name_start = pos + 110
        name = cpio[name_start : name_start + namesize - 1].decode("utf-8", "replace")
        data_start = name_start + namesize
        data_start += (4 - data_start % 4) % 4
        if name == "TRAILER!!!":
            break
        data = cpio[data_start : data_start + filesize]
        if len(data) != filesize:
            fail(f"cpio entry {name} is cut short")
        if norm(name) == WANT:
            if found is not None:
                fail(f"{WANT} twice")
            if mode & 0o170000 != 0o100000:
                fail(f"{WANT} isn't a regular file")
            found = data
        pos = data_start + filesize
        pos += (4 - pos % 4) % 4
    if found is None:
        fail(f"no {WANT}")
    return found, tags.get(1000, ""), tags.get(1022, "")  # NAME, ARCH


def main(argv):
    if len(argv) != 3:
        sys.exit(__doc__)
    with open(argv[1], "rb") as f:
        blob = f.read()
    if argv[1].endswith(".deb"):
        out, name, arch = deb_binary(blob)
    elif argv[1].endswith(".rpm"):
        out, name, arch = rpm_binary(blob)
    else:
        fail("the file name must end in .deb or .rpm")
    with open(argv[2], "wb") as f:
        f.write(out)
    print(f"{name} {arch}")


if __name__ == "__main__":
    main(sys.argv)
