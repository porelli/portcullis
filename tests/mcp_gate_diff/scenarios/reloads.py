"""Config reloads (spec "config reloads (each file refused, then
fixed)"): the store polls every second; each step rewrites a file as
the Hub does (a rename), waits past the poll, then asks."""

import time

import fixtures
from scenarios import Scenario, Step, init_params, post, rpc

G = "gitea.example.com"
WAIT = 2.5  # past the 1 s poll, with margin


def ask(token="alice_gitea", host=G):
    return post(host, rpc("initialize", init_params()), token=token)


def write(name, data):
    def f(ctx):
        ctx.tree.write(name, data)
        time.sleep(WAIT)
    return f


def gate_edit(fn):
    def f(ctx):
        g = fixtures.base_gate()
        fn(g)
        ctx.tree.write_gate(g)
        time.sleep(WAIT)
    return f


def scenarios():
    gf, cf, af = fixtures.GATE_FILE, fixtures.CREDS_FILE, fixtures.ATTRS_FILE
    ok = fixtures.gate_bytes(fixtures.base_gate())
    # I6: the steps after a good file are allowed (initialize reaches the
    # fake companion: container mode, hence needs_companions).
    steps = [
        Step("ok", ask(), expect="allow"),
        Step("gate_garbage", ask(), before=write(gf, b"{nope")),
        Step("gate_fixed", ask(), before=write(gf, ok), expect="allow"),
        Step("gate_removed", ask(), before=write(gf, None)),
        Step("gate_back", ask(), before=write(gf, ok), expect="allow"),
        # expect="deny": a reload Go didn't apply (it still allows) proves
        # nothing about the refusal (round 2).
        Step("gate_disabled", ask(), before=gate_edit(lambda g: g.update(enabled=False)), expect="deny"),
        Step("gate_version_1", ask(), before=gate_edit(lambda g: g.update(version=1))),
        Step("gate_unknown_key", ask(), before=gate_edit(lambda g: g.update(extra=1))),
        Step("gate_limits_changed", ask(), before=gate_edit(lambda g: g["limits"].update(max_request_bytes=1))),
        Step("gate_alice_removed", ask(), before=gate_edit(
            lambda g: fixtures.resource(g, "gitea").update(population=["bob"])), expect="deny"),
        Step("gate_back2", ask(), before=write(gf, ok), expect="allow"),
        Step("creds_garbage", ask(), before=write(cf, b"[]")),
        Step("creds_foreign_key", ask(), before=write(cf, fixtures.creds_bytes(fixtures.creds_doc(foreign=True)))),
        Step("creds_fixed", ask(), before=write(cf, fixtures.creds_bytes(fixtures.creds_doc())), expect="allow"),
        Step("creds_removed", ask(), before=write(cf, None)),
        Step("attrs_garbage", ask(), before=write(af, b"{nope")),
        Step("attrs_v1", ask(), before=write(af, b'{"version":1}')),
        Step("attrs_v2_empty", ask(), before=write(af, b'{"version":2,"fields":{},"users":{},"hosts":{}}')),
        Step("attrs_removed", ask(), before=write(af, None)),
        Step("big_file", ask(), before=write(gf, b" " * (64 << 20) + b"\n")),
        Step("gate_final", ask(), before=write(gf, ok)),
    ]
    out = [Scenario("reloads_each_file", "reloads", steps, needs_companions=True)]
    out.append(Scenario("reloads_start_without_gate_file", "reloads",
                        [Step("off", ask()), Step("on", ask(), before=write(gf, ok), expect="allow")], gate=None,
                        needs_companions=True))
    out.append(Scenario("reloads_start_with_garbage", "reloads",
                        [Step("refused", ask()), Step("fixed", ask(), before=write(gf, ok), expect="allow")],
                        gate=b"{", needs_companions=True))
    return out
