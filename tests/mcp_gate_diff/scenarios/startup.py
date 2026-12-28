"""Start-up (spec "Process, subcommands, env"): the subcommands' exit
codes and output, and every start-up refusal in its pinned order (exit
code and stderr)."""

import fixtures
from scenarios import Scenario

NON_ASCII_HUB = "http://h\u00fcb:8890"  # = hubapi_r1_host_non_ascii.json's input

def _write(name, data):
    def setup(ctx):
        p = ctx.tree.secrets / name
        p.write_bytes(data)
        p.chmod(0o644)
    return setup


def _hub_file(ctx):
    (ctx.tree.root / "hub_data" / "notdir").write_bytes(b"x")


def scenarios():
    ex = dict(group="startup", expect="exit")
    key = "MCP_GATE_AGE_KEY_FILE"
    sec = "MCP_GATE_HUB_SECRET_FILE"
    out = [
        Scenario("startup_usage", args=["bogus"], **ex),
        Scenario("startup_usage_serve_extra", args=["help"], **ex),
        Scenario("startup_keygen", args=["keygen"], **ex),
        Scenario("startup_healthcheck_nothing_listens", args=["healthcheck"], env={"MCP_GATE_LISTEN": "{closed}"}, **ex),
        Scenario("startup_healthcheck_bad_listen", args=["healthcheck"], env={"MCP_GATE_LISTEN": "nocolon"}, **ex),
        Scenario("startup_age_key_missing", env={key: "{secrets}/missing.key"}, **ex),
        Scenario("startup_age_key_empty", env={key: "{secrets}/empty.key"}, setup=_write("empty.key", b""), **ex),
        Scenario("startup_age_key_garbage", env={key: "{secrets}/g.key"}, setup=_write("g.key", b"not a key\n"), **ex),
        Scenario("startup_age_key_two", env={key: "{secrets}/two.key"}, setup=lambda ctx: _write(
            "two.key", (ctx.tree.secrets / "age.key").read_bytes() * 2)(ctx), **ex),
        Scenario("startup_hub_secret_missing", env={sec: "{secrets}/missing"}, **ex),
        Scenario("startup_hub_secret_short", env={sec: "{secrets}/short"},
                 setup=_write("short", b"  " + fixtures.SETUP_SECRETS["short"].encode() + b"  \n"), **ex),
        Scenario("startup_hub_secret_31", env={sec: "{secrets}/s31"},
                 setup=_write("s31", fixtures.SETUP_SECRETS["s31"].encode() + b"\n"), **ex),
        Scenario("startup_hub_url_scheme", env={"MCP_GATE_HUB_URL": "ftp://hub:8890"}, **ex),
        Scenario("startup_hub_url_path", env={"MCP_GATE_HUB_URL": "http://hub:8890/x"}, **ex),
        Scenario("startup_hub_url_port", env={"MCP_GATE_HUB_URL": "http://hub:99999"}, **ex),
        Scenario("startup_hub_url_userinfo", env={"MCP_GATE_HUB_URL": "http://u@hub:8890"}, **ex),
        Scenario("startup_hub_data_missing", env={"MCP_GATE_HUB_DATA": "{hub_data}/missing"}, **ex),
        Scenario("startup_hub_data_not_dir", env={"MCP_GATE_HUB_DATA": "{hub_data}/notdir"}, setup=_hub_file, **ex),
        # After the access log (step 5): in native mode both refuse there.
        Scenario("startup_log_listen_no_port", env={"MCP_GATE_LOG_LISTEN": "8092"}, **ex),
        Scenario("startup_log_listen_empty_port", env={"MCP_GATE_LOG_LISTEN": "127.0.0.1:"}, **ex),
        Scenario("startup_log_listen_busy", env={"MCP_GATE_LOG_LISTEN": "{busy}"}, **ex),
        Scenario("startup_listen_busy", env={"MCP_GATE_LISTEN": "{busy}"}, **ex),
        Scenario("startup_hub_url_non_ascii", env={"MCP_GATE_HUB_URL": NON_ASCII_HUB},
                 # Go serves (container mode only: natively Go stops at the
                 # access log's group first). The pin's own input and its
                 # rust rule (start_refused with its text) decide; the input
                 # is the env value the gates were given (run.py).
                 pin={"file": "hubapi_r1_host_non_ascii.json", "class": "R1", "go_allows": True,
                      "input_path": "input", "input_env": "MCP_GATE_HUB_URL"}, needs_companions=True, **ex),
    ]
    return out
