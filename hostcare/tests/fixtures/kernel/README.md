# Kernel journal fixtures (synthetic)

Every line here is **synthetic** (ruling C10): written by hand, not captured. A
container has no kernel ring buffer of its own, so `journalctl` in the fixture
images can't show kernel errors, and a real host's journal carries its
identifiers. The messages follow the upstream printk formats of the kernels
the named releases ship; the JSON follows what hostcare's own command prints
(`journalctl _TRANSPORT=kernel --priority=info --output=json
--output-fields=MESSAGE,PRIORITY,SYSLOG_FACILITY,_KERNEL_SUBSYSTEM,_KERNEL_DEVICE …`):
every line has `SYSLOG_FACILITY` `0` (journald writes it for every kernel
record), and the two dev_printk lines (the nvme controller timeouts) carry
`_KERNEL_SUBSYSTEM` `nvme` and `_KERNEL_DEVICE` `c<major>:<minor>`; the other
messages are plain printk and carry neither. With `--output-fields`, journalctl still
always prints `__CURSOR`, `__REALTIME_TIMESTAMP`, `__MONOTONIC_TIMESTAMP` and
`_BOOT_ID`, plus `__SEQNUM` / `__SEQNUM_ID` from systemd 254 (so not on
Debian 12's 252). Numbers are JSON strings, as journalctl writes them.

Boot ids, seqnum ids, cursors, container ids and pod ids are placeholders, not
taken from any host.

| File | Kernel | Lines |
|---|---|---|
| `debian-12.jsonl` | 6.1 (`linux-image-6.1.0-*-amd64`), systemd 252 | block-layer I/O error (`blk_print_req_error`), NVMe timeout (6.1 wording), `EXT4-fs error`, ext4 read-only remount, MCE events logged, a segfault, a Docker memcg OOM (`oom-kill:` summary + `Killed process`) |
| `debian-13.jsonl` | 6.12, systemd 257 | libata `exception Emask` + `failed command`, EDAC CE, a global OOM (no container), a segfault |
| `ubuntu-24.04.jsonl` | 6.8 (`-generic`), systemd 255 | NVMe status error (`nvme_log_error`), ext4 read-only remount, an MCE on a CPU, a segfault of a process whose name has a space, a k3s (`cri-containerd`) memcg OOM |
| `fedora-44.jsonl` | 6.x (Fedora's current), systemd 258 | `Buffer I/O error`, `critical medium error`, NVMe timeouts (6.x wording; a Flush, opcode `0`), XFS corruption + shutdown, BTRFS transaction abort + forced readonly, a rootless Podman (`libpod`) memcg OOM, a `traps:` general protection fault, APEI/GHES, EDAC UE, an EDAC CE with an empty message and a spaced label, an XFS metadata I/O shutdown |
| `noise.jsonl` | mixed | err / warning / info lines no pattern matches (ACPI, USB, integrity, Bluetooth, a read-only *mount*, the OOM reaper, `invoked oom-killer`, nouveau): all ignored |

The expected category, subject and container of every line are in
`hostcare/src/kernel.rs` (`classifier_variants`).
