#!/usr/bin/env python3
"""tests/test_hostcare_package_binary.py: .github/ci/hostcare-package-binary.py
reads the binary and the name / architecture out of a synthetic .deb (ar,
control.tar.gz, data.tar.xz) and a synthetic .rpm (lead, signature header,
header with NAME / ARCH, xz cpio newc payload), and refuses broken ones.
The real packages go through it in CI hostcare-rust (hostcare-image.sh).
Stdlib unittest; CI unit-tests.
"""

import gzip
import io
import lzma
import pathlib
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOL = ROOT / ".github" / "ci" / "hostcare-package-binary.py"
WANT = "./usr/libexec/portcullis/hostcare"
PAYLOAD = b"\x7fELF-not-really" * 100


def tar(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in files:
            ti = tarfile.TarInfo(name)
            if data is None:
                ti.type = tarfile.DIRTYPE
                t.addfile(ti)
            else:
                ti.size = len(data)
                t.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def ar_member(name, body):
    hdr = f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(body):<10}".encode() + b"`\n"
    return hdr + body + (b"\n" if len(body) % 2 else b"")


def deb(files=None, control="Package: portcullis-hostcare\nArchitecture: amd64\n", data_name="data.tar.xz"):
    if files is None:
        files = [("./usr", None), (WANT, PAYLOAD)]
    data = tar(files)
    data = lzma.compress(data) if data_name.endswith(".xz") else gzip.compress(data)
    return (b"!<arch>\n" + ar_member("debian-binary", b"2.0\n")
            + ar_member("control.tar.gz", gzip.compress(tar([("./control", control.encode())])))
            + ar_member(data_name, data))


def cpio(files):
    out = b""
    for i, (name, mode, data) in enumerate(files + [("TRAILER!!!", 0, b"")]):
        n = name.encode() + b"\x00"
        fields = [i + 1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(n), 0]
        hdr = b"070701" + b"".join(b"%08x" % f for f in fields)
        entry = hdr + n
        entry += b"\x00" * ((4 - len(entry) % 4) % 4)
        entry += data
        entry += b"\x00" * ((4 - len(entry) % 4) % 4)
        out += entry
    return out


def header(strings, pad):
    index, store = b"", b""
    for tag, value in strings:
        index += struct.pack(">IIII", tag, 6, len(store), 1)
        store += value.encode() + b"\x00"
    h = b"\x8e\xad\xe8\x01" + b"\x00" * 4 + struct.pack(">II", len(strings), len(store)) + index + store
    if pad:
        h += b"\x00" * ((8 - len(h) % 8) % 8)
    return h


def rpm(files=None, name="portcullis-hostcare", arch="x86_64", payload=None):
    if files is None:
        files = [("./usr/libexec/portcullis/hostcare", 0o100755, PAYLOAD)]
    lead = b"\xed\xab\xee\xdb\x03\x00\x00\x00" + b"\x00" * 88
    body = lzma.compress(cpio(files)) if payload is None else payload
    return lead + header([], pad=True) + header([(1000, name), (1022, arch)], pad=False) + body


class PackageBinary(unittest.TestCase):
    def run_tool(self, blob, suffix):
        with tempfile.TemporaryDirectory() as d:
            pkg = pathlib.Path(d) / f"p.{suffix}"
            out = pathlib.Path(d) / "bin"
            pkg.write_bytes(blob)
            r = subprocess.run([sys.executable, "-I", str(TOOL), str(pkg), str(out)],
                               capture_output=True, text=True)
            return r, (out.read_bytes() if out.exists() else None)

    def ok(self, blob, suffix, fields):
        r, got = self.run_tool(blob, suffix)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), fields)
        self.assertEqual(got, PAYLOAD)

    def refused(self, blob, suffix, msg):
        r, _ = self.run_tool(blob, suffix)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn(msg, r.stderr)

    def test_deb(self):
        self.ok(deb(), "deb", "portcullis-hostcare amd64")

    def test_deb_gzip_data(self):
        self.ok(deb(data_name="data.tar.gz"), "deb", "portcullis-hostcare amd64")

    def test_deb_fields(self):
        self.ok(deb(control="Package: other\nVersion: 1\nArchitecture: arm64\nDescription: x\n more\n"),
                "deb", "other arm64")

    def test_deb_without_binary(self):
        self.refused(deb(files=[("./usr/bin/other", b"x")]), "deb", "no usr/libexec/portcullis/hostcare")

    def test_deb_binary_twice(self):
        self.refused(deb(files=[(WANT, PAYLOAD), ("usr/libexec/portcullis/hostcare", PAYLOAD)]), "deb", "twice")

    def test_deb_not_ar(self):
        self.refused(b"PK\x03\x04" + b"\x00" * 100, "deb", "not an ar archive")

    def test_deb_zstd(self):
        self.refused(deb(data_name="data.tar.zst"), "deb", "unsupported data.tar.zst")

    def test_rpm(self):
        self.ok(rpm(), "rpm", "portcullis-hostcare x86_64")

    def test_rpm_gzip(self):
        files = [("./usr/libexec/portcullis/hostcare", 0o100755, PAYLOAD)]
        self.ok(rpm(payload=gzip.compress(cpio(files)), arch="aarch64"), "rpm", "portcullis-hostcare aarch64")

    def test_rpm_other_files_first(self):
        files = [("./usr/share/doc/x", 0o100644, b"abc"), ("./usr/libexec/portcullis/hostcare", 0o100755, PAYLOAD)]
        self.ok(rpm(files=files), "rpm", "portcullis-hostcare x86_64")

    def test_rpm_without_binary(self):
        self.refused(rpm(files=[("./usr/bin/other", 0o100755, b"x")]), "rpm", "no usr/libexec/portcullis/hostcare")

    def test_rpm_binary_a_link(self):
        self.refused(rpm(files=[("./usr/libexec/portcullis/hostcare", 0o120777, b"/bin/sh")]), "rpm", "isn't a regular file")

    def test_rpm_zstd_payload(self):
        self.refused(rpm(payload=b"\x28\xb5\x2f\xfd" + b"\x00" * 50), "rpm", "neither xz nor gzip")

    def test_rpm_bad_lead(self):
        self.refused(b"\x00" * 200, "rpm", "lead magic")

    def test_wrong_suffix(self):
        self.refused(deb(), "tar", "must end in .deb or .rpm")


if __name__ == "__main__":
    unittest.main()
