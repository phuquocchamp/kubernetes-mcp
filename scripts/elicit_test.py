#!/usr/bin/env python3
"""resource_delete confirmation round trip against a stub Kubernetes API server.

    python3 -I scripts/elicit_test.py --bin target/debug/kubernetes-mcp

The stub serves discovery, one Pod (shop/api) and its DELETE over plain http with
token auth. Checks that retyping the name deletes exactly once, that a wrong name
or a decline deletes nothing, and that without a dialog confirm=true needs the plan_hash taken
from NEEDS_CONFIRMATION (a missing or other hash confirms nothing) and is refused on a prod
context but honoured elsewhere.
"""
import argparse
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading

deletes = []
POD = {
    "apiVersion": "v1", "kind": "Pod",
    "metadata": {"name": "api", "namespace": "shop", "uid": "uid-1", "resourceVersion": "10",
                 "labels": {"app": "api"}},
    "spec": {"containers": [{"name": "app", "image": "example/api:1"}]},
    "status": {"phase": "Running"},
}
GROUPS = {"kind": "APIGroupList", "apiVersion": "v1", "groups": []}
CORE = {"kind": "APIVersions", "versions": ["v1"]}
CORE_V1 = {
    "kind": "APIResourceList", "groupVersion": "v1",
    "resources": [
        {"name": "pods", "singularName": "pod", "namespaced": True, "kind": "Pod",
         "verbs": ["create", "delete", "get", "list", "patch", "update", "watch"]},
        {"name": "namespaces", "singularName": "namespace", "namespaced": False, "kind": "Namespace",
         "verbs": ["create", "delete", "get", "list", "patch", "update", "watch"]},
    ],
}
EMPTY_LIST = {"kind": "List", "apiVersion": "v1", "metadata": {}, "items": []}


class Stub(http.server.BaseHTTPRequestHandler):
    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/api":
            self._send(200, CORE)
        elif path == "/apis":
            self._send(200, GROUPS)
        elif path == "/api/v1":
            self._send(200, CORE_V1)
        elif path == "/api/v1/namespaces/shop/pods/api":
            self._send(200, POD)
        else:
            self._send(200, EMPTY_LIST)

    def do_DELETE(self):
        deletes.append(self.path.split("?")[0])
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        self._send(200, POD)

    def log_message(self, *a):
        pass


def write_kubeconfig(path, port, context):
    with open(path, "w") as f:
        json.dump({
            "apiVersion": "v1", "kind": "Config", "current-context": context,
            "clusters": [{"name": "stub", "cluster": {"server": f"http://127.0.0.1:{port}"}}],
            "users": [{"name": "stub", "user": {"token": "stub-token"}}],
            "contexts": [{"name": context, "context": {"cluster": "stub", "user": "stub", "namespace": "shop"}}],
        }, f)


def delete_pod(kubeconfig, context, capabilities, answer=None, confirm=False, prod=False, plan_hash=None):
    """Calls resource_delete; `answer` is the client's reply to elicitation/create."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("KUBERNETES_")}
    env.update(KUBECONFIG=kubeconfig, KUBERNETES_TIER="danger", KUBERNETES_CONTEXT=context)
    if prod:
        env["KUBERNETES_PROD_CONTEXTS"] = "prod*"
    p = subprocess.Popen([BIN], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                         env=env, text=True)
    asked = []

    def send(m):
        p.stdin.write(json.dumps(m) + "\n")
        p.stdin.flush()

    def call(id_, method, params):
        send({"jsonrpc": "2.0", "id": id_, "method": method, "params": params})
        while True:
            line = p.stdout.readline()
            if not line:
                raise RuntimeError("server closed stdout")
            m = json.loads(line)
            if "method" in m:  # a server request or notification, never our response
                if m["method"] == "elicitation/create":
                    asked.append(m["params"]["message"])
                    send({"jsonrpc": "2.0", "id": m["id"], "result": answer})
                continue
            if m.get("id") == id_:
                if "error" in m:
                    raise RuntimeError(f"{method}: {m['error']}")
                return m["result"]

    try:
        call(1, "initialize", {"protocolVersion": "2025-11-25", "capabilities": capabilities,
                               "clientInfo": {"name": "t", "version": "0"}})
        send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
        args = {"kind": "Pod", "name": "api", "namespace": "shop", "confirm": confirm}
        if plan_hash is not None:
            args["plan_hash"] = plan_hash
        r = call(2, "tools/call", {"name": "resource_delete", "arguments": args})
    finally:
        p.stdin.close()
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()
    try:
        body = json.loads(r["content"][0]["text"])
    except (KeyError, IndexError, ValueError):
        body = {}
    return r.get("isError", False), body, asked


def check(name, cond):
    print(("ok   " if cond else "FAIL ") + name)
    return bool(cond)


def main():
    global BIN
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default="target/debug/kubernetes-mcp")
    BIN = ap.parse_args().bin
    try:
        run()
    except (RuntimeError, OSError, ValueError) as e:
        print(f"FAIL {e}")
        sys.exit(1)


def run():

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Stub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    form = {"elicitation": {"form": {}}}
    want = ["/api/v1/namespaces/shop/pods/api"]
    ok = True

    with tempfile.TemporaryDirectory() as tmp:
        kc_dev = os.path.join(tmp, "dev.yaml")
        kc_prod = os.path.join(tmp, "prod.yaml")
        write_kubeconfig(kc_dev, srv.server_port, "dev-stub")
        write_kubeconfig(kc_prod, srv.server_port, "prod-stub")

        deletes.clear()
        err, body, asked = delete_pod(kc_prod, "prod-stub", form, {"action": "accept", "content": {"name": "api"}},
                                      prod=True)
        ok &= check("retyped name on a prod context: deleted once", not err and deletes == want and len(asked) == 1)
        print("     prompt:", asked[0].replace("\n", " | ") if asked else None)

        deletes.clear()
        err, body, asked = delete_pod(kc_dev, "dev-stub", form, {"action": "accept", "content": {"name": "wrong"}},
                                      confirm=True)
        ok &= check("wrong name: POLICY_DENIED, no DELETE, even with confirm=true",
                    err and body.get("code") == "POLICY_DENIED" and not deletes)

        deletes.clear()
        err, body, asked = delete_pod(kc_dev, "dev-stub", form, {"action": "decline"}, confirm=True)
        ok &= check("declined dialog: POLICY_DENIED, no DELETE",
                    err and body.get("code") == "POLICY_DENIED" and not deletes)

        deletes.clear()
        err, body, asked = delete_pod(kc_prod, "prod-stub", {}, confirm=True, prod=True, plan_hash="0" * 16)
        ok &= check("no dialog, prod context, confirm=true: POLICY_DENIED, no DELETE",
                    err and body.get("code") == "POLICY_DENIED" and not deletes and not asked)

        deletes.clear()
        err, body, asked = delete_pod(kc_dev, "dev-stub", {})
        ok &= check("no dialog, confirm=false: NEEDS_CONFIRMATION, no DELETE",
                    err and body.get("code") == "NEEDS_CONFIRMATION" and not deletes)
        plan_hash = (body.get("details") or {}).get("plan_hash")
        ok &= check("NEEDS_CONFIRMATION carries the plan hash", isinstance(plan_hash, str) and len(plan_hash) == 16)

        deletes.clear()
        err, body, asked = delete_pod(kc_dev, "dev-stub", {}, confirm=True)
        ok &= check("no dialog, non-prod, confirm=true without plan_hash: NEEDS_CONFIRMATION, no DELETE",
                    err and body.get("code") == "NEEDS_CONFIRMATION" and not deletes)

        deletes.clear()
        err, body, asked = delete_pod(kc_dev, "dev-stub", {}, confirm=True, plan_hash="0" * 16)
        ok &= check("no dialog, non-prod, confirm=true with another plan_hash: NEEDS_CONFIRMATION, no DELETE",
                    err and body.get("code") == "NEEDS_CONFIRMATION" and not deletes)

        deletes.clear()
        err, body, asked = delete_pod(kc_dev, "dev-stub", {}, confirm=True, plan_hash=plan_hash)
        ok &= check("no dialog, non-prod, confirm=true with the plan_hash: deleted once",
                    not err and deletes == want)

    srv.shutdown()
    sys.exit(0 if ok else 1)


BIN = ""
main()
