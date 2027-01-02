#!/usr/bin/env python3
"""tests/test_rust_image_files.py: .github/ci/rust-image-files.py passes a
group-gate-shaped `docker save` archive and fails each bad one, one rule at
a time; and the same for runtime `none` (hostcare's image: two binaries
and, with --data, its four packages)
(a synthetic ELF and synthetic layers: no Docker). Stdlib unittest;
CI unit-tests.
"""

import io
import json
import pathlib
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
CHECK = ROOT / ".github" / "ci" / "rust-image-files.py"
BIN = "usr/local/bin/group-gate"
NONE_BINS = ("hostcare-linux-amd64", "hostcare-linux-arm64")
NONE_PKGS = tuple(f"hostcare-linux-{a}.{f}" for a in ("amd64", "arm64") for f in ("deb", "rpm"))
PKG_ARGS = ("--also", "/" + NONE_BINS[1]) + tuple(x for n in NONE_PKGS for x in ("--data", "/" + n))

PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_GNU_STACK, PT_GNU_RELRO = 1, 2, 3, 0x6474E551, 0x6474E552


def elf(interp=False, stack=True, stack_x=False, relro=True, dynamic=True, flags=((30, 0x8),)):
    """A minimal 64-bit LE ELF header + program headers (+ dynamic section)."""
    segs = [(PT_LOAD, 5)]
    if interp:
        segs.append((PT_INTERP, 4))
    if stack:
        segs.append((PT_GNU_STACK, 7 if stack_x else 6))
    if relro:
        segs.append((PT_GNU_RELRO, 4))
    if dynamic:
        segs.append((PT_DYNAMIC, 6))
    phoff, phsz = 64, 56
    dyn_off = phoff + phsz * len(segs)
    dyn = b"".join(struct.pack("<qQ", t, v) for t, v in flags) + struct.pack("<qQ", 0, 0)
    head = bytearray(64)
    head[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<Q", head, 0x20, phoff)
    struct.pack_into("<HH", head, 0x36, phsz, len(segs))
    ph = b""
    for t, f in segs:
        off, size = (dyn_off, len(dyn)) if t == PT_DYNAMIC else (0, 0)
        ph += struct.pack("<IIQQQQQQ", t, f, off, 0, 0, size, size, 8)
    return bytes(head) + ph + dyn


def entry(name, data=b"", mode=0o755, uid=0, gid=0, kind=tarfile.REGTYPE):
    return dict(name=name, data=data, mode=mode, uid=uid, gid=gid, kind=kind)


def good_files():
    return [
        entry("usr/", kind=tarfile.DIRTYPE),
        entry("usr/local/", kind=tarfile.DIRTYPE),
        entry("usr/local/bin/", kind=tarfile.DIRTYPE),
        entry(BIN, elf()),
        entry("data/", mode=0o750, uid=10003, gid=10001, kind=tarfile.DIRTYPE),
    ]


def layer(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for f in files:
            ti = tarfile.TarInfo(f["name"])
            ti.type, ti.mode, ti.uid, ti.gid = f["kind"], f["mode"], f["uid"], f["gid"]
            if f["kind"] == tarfile.SYMTYPE:
                ti.linkname = "/bin/sh"
            ti.size = len(f["data"]) if f["kind"] == tarfile.REGTYPE else 0
            t.addfile(ti, io.BytesIO(f["data"]) if ti.size else None)
    return buf.getvalue()


def save(path, *layer_files):
    with tarfile.open(path, "w") as t:
        names = []
        for i, files in enumerate(layer_files):
            blob = layer(files)
            name = f"blobs/sha256/{i:064x}"
            ti = tarfile.TarInfo(name)
            ti.size = len(blob)
            t.addfile(ti, io.BytesIO(blob))
            names.append(name)
        m = json.dumps([{"Config": "c.json", "RepoTags": ["x:test"], "Layers": names}]).encode()
        ti = tarfile.TarInfo("manifest.json")
        ti.size = len(m)
        t.addfile(ti, io.BytesIO(m))


def run(tmp, *layer_files, extra=("/data",)):
    p = pathlib.Path(tmp) / "image.tar"
    save(p, *layer_files)
    return subprocess.run(
        [sys.executable, "-I", str(CHECK), str(p), "/" + BIN, "10003:10003", *extra],
        capture_output=True, text=True,
    )


def setgid_data_files():
    """wg's shape: /data 10006:10001 2750 (setgid)."""
    return replace(good_files(), "data", mode=0o2750, uid=10006, gid=10001)


def replace(files, name, **kw):
    return [dict(f, **kw) if f["name"].rstrip("/") == name else f for f in files]


class ImageFiles(unittest.TestCase):
    def check_fails(self, want, *layer_files, extra=("/data",)):
        with tempfile.TemporaryDirectory() as tmp:
            r = run(tmp, *layer_files, extra=extra)
        self.assertNotEqual(r.returncode, 0, f"passed: {r.stdout}")
        self.assertIn(want, r.stderr)

    def test_good(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = run(tmp, good_files()[:-1], good_files()[-1:])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("full RELRO", r.stdout)

    def test_good_bind_now_variants(self):
        for flags in (((24, 0),), ((0x6FFFFFFB, 0x1),), ((30, 0x8 | 0x10),)):
            with tempfile.TemporaryDirectory() as tmp:
                r = run(tmp, replace(good_files(), BIN, data=elf(flags=flags)))
            self.assertEqual(r.returncode, 0, (flags, r.stderr))

    def test_extra_file(self):
        self.check_fails("unexpected files", good_files() + [entry("bin/sh", b"x")])

    def test_extra_file_in_upper_layer(self):
        self.check_fails("unexpected files", good_files(), [entry("etc/passwd", b"root:x:0:0")])

    def test_missing_binary(self):
        self.check_fails("missing", [f for f in good_files() if f["name"] != BIN])

    def test_missing_extra(self):
        self.check_fails("missing", [f for f in good_files() if f["name"] != "data/"])

    def test_whiteout(self):
        self.check_fails("whiteout", good_files(), [entry("usr/local/bin/.wh.busybox")])

    def test_symlink(self):
        self.check_fails("not a plain file", good_files() + [entry("usr/local/bin/sh", kind=tarfile.SYMTYPE)])

    def test_setuid_binary(self):
        self.check_fails("setuid", replace(good_files(), BIN, mode=0o4755))

    def test_setgid_dir(self):
        self.check_fails("setuid", replace(good_files(), "data", mode=0o2750))

    # A setgid /data passes only when the call names its mode (`/data=2750`).
    def test_good_setgid_data_with_expected_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = run(tmp, setgid_data_files(), extra=("/data=2750",))
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_setgid_data_in_upper_layer_with_expected_mode(self):
        files = setgid_data_files()
        with tempfile.TemporaryDirectory() as tmp:
            r = run(tmp, files[:-1], files[-1:], extra=("/data=2750",))
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_setgid_data_without_expected_mode(self):
        self.check_fails("setuid", setgid_data_files())

    def test_expected_mode_but_not_setgid(self):
        self.check_fails("want a directory of 2750", good_files(), extra=("/data=2750",))

    def test_expected_mode_other_bits(self):
        self.check_fails("want a directory of 2750", replace(setgid_data_files(), "data", mode=0o2770),
                         extra=("/data=2750",))

    def test_expected_mode_setuid_too(self):
        self.check_fails("setuid", replace(setgid_data_files(), "data", mode=0o6750), extra=("/data=2750",))

    def test_expected_mode_on_a_file(self):
        files = [f for f in setgid_data_files() if f["name"] != "data/"]
        files.append(entry("data", b"x", mode=0o2750, uid=10006, gid=10001))
        self.check_fails("setuid", files, extra=("/data=2750",))

    def test_expected_mode_other_setgid_still_fails(self):
        self.check_fails("setuid", replace(setgid_data_files(), BIN, mode=0o2755), extra=("/data=2750",))
        self.check_fails("setuid", replace(setgid_data_files(), "usr/local", mode=0o2755),
                         extra=("/data=2750",))

    def test_expected_mode_only_2750(self):
        self.check_fails("only expected mode is 2750", replace(setgid_data_files(), "data", mode=0o2755),
                         extra=("/data=2755",))

    def test_binary_not_root(self):
        self.check_fails("owned by", replace(good_files(), BIN, uid=10003, gid=10003))

    def test_binary_root_group_other(self):
        self.check_fails("owned by", replace(good_files(), BIN, gid=10003))

    def test_binary_group_writable(self):
        self.check_fails("writable", replace(good_files(), BIN, mode=0o775))

    def test_binary_world_writable(self):
        self.check_fails("writable", replace(good_files(), BIN, mode=0o757))

    def test_binary_not_executable(self):
        self.check_fails("not executable", replace(good_files(), BIN, mode=0o750))

    def test_not_elf(self):
        self.check_fails("not a 64-bit", replace(good_files(), BIN, data=b"#!/bin/sh\n" + bytes(80)))

    def test_interpreter(self):
        self.check_fails("interpreter", replace(good_files(), BIN, data=elf(interp=True)))

    def test_exec_stack(self):
        self.check_fails("executable (or unmarked) stack", replace(good_files(), BIN, data=elf(stack_x=True)))

    def test_no_stack_marker(self):
        self.check_fails("executable (or unmarked) stack", replace(good_files(), BIN, data=elf(stack=False)))

    def test_no_relro(self):
        self.check_fails("no RELRO", replace(good_files(), BIN, data=elf(relro=False)))

    def test_partial_relro(self):
        self.check_fails("partial RELRO", replace(good_files(), BIN, data=elf(flags=((30, 0x10),))))

    def test_no_dynamic(self):
        self.check_fails("no dynamic section", replace(good_files(), BIN, data=elf(dynamic=False)))


def hostcare_files():
    """hostcare's shape: two static binaries at the root, 0:0 0555."""
    return [entry(n, elf(), mode=0o555) for n in NONE_BINS]


def run_none(tmp, *layer_files, args=("--also", "/" + NONE_BINS[1])):
    p = pathlib.Path(tmp) / "image.tar"
    save(p, *layer_files)
    return subprocess.run(
        [sys.executable, "-I", str(CHECK), str(p), "/" + NONE_BINS[0], "none", *args],
        capture_output=True, text=True,
    )


class NoneRuntime(unittest.TestCase):
    """runtime `none`: an image that is only `docker create`d and copied from."""

    def check_fails(self, want, *layer_files, args=("--also", "/" + NONE_BINS[1])):
        with tempfile.TemporaryDirectory() as tmp:
            r = run_none(tmp, *layer_files, args=args)
        self.assertNotEqual(r.returncode, 0, f"passed: {r.stdout}")
        self.assertIn(want, r.stderr)

    def test_none_runtime_two_binaries_ok(self):
        files = hostcare_files()
        with tempfile.TemporaryDirectory() as tmp:
            r = run_none(tmp, files[:1], files[1:])
        self.assertEqual(r.returncode, 0, r.stderr)
        for n in NONE_BINS:
            self.assertIn(n, r.stdout)

    def test_none_runtime_extra_file_fails(self):
        self.check_fails("unexpected file", hostcare_files() + [entry("etc/passwd", b"root:x:0:0")])

    def test_none_runtime_data_dir_fails(self):
        self.check_fails("unexpected file", hostcare_files() + [entry("data/", kind=tarfile.DIRTYPE)])

    def test_none_runtime_second_binary_missing(self):
        self.check_fails("missing", hostcare_files()[:1])

    def test_none_runtime_mode_not_0555(self):
        for name in NONE_BINS:
            for mode in (0o755, 0o500):
                self.check_fails("want 0:0 555", replace(hostcare_files(), name, mode=mode))

    def test_none_runtime_not_root(self):
        for name in NONE_BINS:
            self.check_fails("want 0:0 555", replace(hostcare_files(), name, uid=1000))
            self.check_fails("want 0:0 555", replace(hostcare_files(), name, gid=1000))

    def test_none_runtime_each_elf_checked(self):
        for name in NONE_BINS:
            self.check_fails("interpreter", replace(hostcare_files(), name, data=elf(interp=True)))
            self.check_fails("partial RELRO", replace(hostcare_files(), name, data=elf(flags=((30, 0x10),))))

    def test_none_runtime_binary_is_a_directory(self):
        self.check_fails("not a regular file", replace(hostcare_files(), NONE_BINS[1], kind=tarfile.DIRTYPE, data=b""))

    def test_none_runtime_bad_args(self):
        for args in (("--also",), ("/" + NONE_BINS[1],), ("--also", "/data=2750")):
            self.check_fails("usage", hostcare_files(), args=args)


def hostcare_pkg_files():
    """hostcare's image with its packages: the binaries 0555, the packages
    0:0 0444 (an ar archive / an rpm lead, never an ELF)."""
    return hostcare_files() + [
        entry(n, b"!<arch>\n" if n.endswith(".deb") else b"\xed\xab\xee\xdb", mode=0o444) for n in NONE_PKGS
    ]


class NoneRuntimePackages(unittest.TestCase):
    """runtime `none` with --data: hostcare's binaries and packages."""

    def check_fails(self, want, *layer_files):
        with tempfile.TemporaryDirectory() as tmp:
            r = run_none(tmp, *layer_files, args=PKG_ARGS)
        self.assertNotEqual(r.returncode, 0, f"passed: {r.stdout}")
        self.assertIn(want, r.stderr)

    def test_packages_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = run_none(tmp, hostcare_pkg_files(), args=PKG_ARGS)
        self.assertEqual(r.returncode, 0, r.stderr)
        for n in NONE_BINS + NONE_PKGS:
            self.assertIn(n, r.stdout)

    def test_packages_without_data_flags_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = run_none(tmp, hostcare_pkg_files())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("unexpected file", r.stderr)

    def test_package_missing(self):
        self.check_fails("missing", hostcare_pkg_files()[:-1])

    def test_package_mode_not_0444(self):
        for name in NONE_PKGS:
            for mode in (0o644, 0o555, 0o400):
                self.check_fails("want 0:0 444", replace(hostcare_pkg_files(), name, mode=mode))

    def test_package_not_root(self):
        self.check_fails("want 0:0 444", replace(hostcare_pkg_files(), NONE_PKGS[0], uid=1000))
        self.check_fails("want 0:0 444", replace(hostcare_pkg_files(), NONE_PKGS[3], gid=1000))

    def test_package_empty_or_elf(self):
        self.check_fails("is empty", replace(hostcare_pkg_files(), NONE_PKGS[1], data=b""))
        self.check_fails("is an ELF", replace(hostcare_pkg_files(), NONE_PKGS[2], data=elf()))

    def test_package_is_a_directory(self):
        self.check_fails("not a regular file", replace(hostcare_pkg_files(), NONE_PKGS[0], kind=tarfile.DIRTYPE, data=b""))

    def test_bad_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = run_none(tmp, hostcare_pkg_files(), args=("--extra", "/" + NONE_PKGS[0]))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("usage", r.stderr)


if __name__ == "__main__":
    unittest.main()
