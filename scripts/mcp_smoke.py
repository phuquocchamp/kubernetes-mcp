#!/usr/bin/env python3
"""Stdio smoke test: initialize and tools/list per KUBERNETES_CONTEXTS value against the built server.

    python3 -I scripts/mcp_smoke.py --bin target/debug/kubernetes-mcp

Uses a KUBECONFIG that does not exist: the server must still start and list
tools, because nothing contacts a cluster before a tool call. The highest tier of
any entry decides the tool set. Exits nonzero on any mismatch with the tool sets
in docs/CONTRACT.md section 2.
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile

READ = [
    "whoami", "can_i", "context_list", "api_resources", "resource_list", "resource_get",
    "events_list", "pod_logs", "top", "secret_get", "workload_diagnose", "traffic_trace",
    "env_diff", "rollout_watch",
]
WRITE = ["resource_apply", "resource_patch", "scale", "rollout_restart", "rollout_undo", "rollout_guard"]
DANGER = ["resource_delete", "node_drain", "pod_exec", "apply_force"]
EXPECTED = {
    "read": set(READ),
    "write": set(READ + WRITE),
    "danger": set(READ + WRITE + DANGER),
}
COUNTS = {"read": 14, "write": 20, "danger": 24}
# KUBERNETES_CONTEXTS value -> highest tier of its entries
CASES = [
    ("ctx:read", "read"),
    ("ctx:write", "write"),
    ("ctx:danger", "danger"),
    ("a:write, b:read", "write"),
]


def session(binary, contexts, missing_kubeconfig):
    env = dict(os.environ)
    for k in [k for k in env if k.startswith("KUBERNETES_")]:
        del env[k]
    env["KUBECONFIG"] = missing_kubeconfig
    env["KUBERNETES_CONTEXTS"] = contexts
    p = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env=env, text=True)

    def send(msg):
        p.stdin.write(json.dumps(msg) + "\n")
        p.stdin.flush()

    def rpc(id_, method, params):
        send({"jsonrpc": "2.0", "id": id_, "method": method, "params": params})
        while True:
            line = p.stdout.readline()
            if not line:
                p.wait(timeout=5)
                raise RuntimeError(f"server closed stdout (exit {p.returncode}); stderr:\n{p.stderr.read()}")
            m = json.loads(line)  # anything but JSON on stdout is a bug
            if "method" not in m and m.get("id") == id_:
                return m

    try:
        init = rpc(1, "initialize", {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "smoke", "version": "0"},
        })["result"]
        send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
        tools = rpc(2, "tools/list", {})["result"]["tools"]
    finally:
        p.stdin.close()
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()
    return init, tools


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default="target/debug/kubernetes-mcp")
    binary = ap.parse_args().bin
    ok = True
    with tempfile.TemporaryDirectory() as tmp:
        missing = os.path.join(tmp, "no-such-kubeconfig")
        for contexts, tier in CASES:
            try:
                init, tools = session(binary, contexts, missing)
            except (RuntimeError, OSError, ValueError) as e:
                print(f"FAIL contexts={contexts!r}: {e}")
                ok = False
                continue
            names = [t["name"] for t in tools]
            problems = []
            if len(names) != COUNTS[tier]:
                problems.append(f"expected {COUNTS[tier]} tools, got {len(names)}")
            if set(names) != EXPECTED[tier]:
                problems.append(f"missing={sorted(EXPECTED[tier] - set(names))} extra={sorted(set(names) - EXPECTED[tier])}")
            if names != sorted(names):
                problems.append("tools/list is not sorted by name")
            for t in tools:
                a = t.get("annotations") or {}
                if t["name"] in READ and a.get("readOnlyHint") is not True:
                    problems.append(f"{t['name']}: readOnlyHint is not true")
                if t["name"] in DANGER and a.get("destructiveHint") is not True:
                    problems.append(f"{t['name']}: destructiveHint is not true")
            ok &= not problems
            print(f"{'ok  ' if not problems else 'FAIL'} contexts={contexts!r:<18} tier={tier:<6} protocol={init['protocolVersion']} "
                  f"server={init['serverInfo']['name']} tools={len(names)}")
            for line in problems:
                print(f"     {line}")
    sys.exit(0 if ok else 1)


main()
