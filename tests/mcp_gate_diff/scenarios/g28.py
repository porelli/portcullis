"""G28 (spec "G28 (a writer failing or stuck)"): /data on a 1 MiB tmpfs
(container mode, sudo) that the harness fills between steps: the
access-log writer fails, a tools/call is then refused 503
deny:unloggable and never forwarded (Review Focus 6); space back, the
writer recovers. The stuck-writer case (a write blocked > 5 s) needs a
filesystem that blocks, which no stock runner has: it stays with the unit
tests (tests/accesslog.rs reserve_refused_when_stuck)."""

import time

from scenarios import Scenario, Step, allow, handshake, in_session, rpc

G = "gitea.example.com"


def _mount(ctx):
    ctx.net.sudo("mount", "-t", "tmpfs", "-o", "size=1m,mode=0750,uid=10005,gid=10001", "tmpfs", str(ctx.tree.data))
    ctx.tree.mounted = True


def _fill(ctx):
    ctx.net.sudo("dd", "if=/dev/zero", "of=%s" % (ctx.tree.data / "fill"), "bs=64k", "count=64")
    time.sleep(0.5)


def _free(ctx):
    ctx.net.sudo("rm", "-f", "--", str(ctx.tree.data / "fill"))
    time.sleep(2.0)


def scenarios():
    st = allow(handshake(G, "alice_gitea", prefix="w_"))
    s = lambda m: in_session(G, "alice_gitea", "w_initialize", m)  # noqa: E731
    call = lambda mid: rpc("tools/call", {"name": "list_issues", "arguments": {}}, mid=mid)  # noqa: E731
    st += allow([Step("w_call_ok", s(call(2)))])
    st += [
        Step("w_list_disk_full", s(rpc("tools/list", mid=3)), before=_fill),
        Step("w_call_unloggable", s(call(4))),
        Step("w_call_unloggable_again", s(call(5))),
    ]
    st += allow([Step("w_call_recovered", s(call(6)), before=_free)])
    return [Scenario("g28_disk_full", "g28", st, setup=_mount, needs_companions=True)]
