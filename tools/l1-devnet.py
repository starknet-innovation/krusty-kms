"""Run the public Starknet L1 node and check Krusty transactions on loopback."""

import contextlib
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


@contextlib.contextmanager
def process(*args):
    with subprocess.Popen([*args, "--run-secs", "120"], stdout=subprocess.DEVNULL) as child:
        try:
            yield child
        finally:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)


def ports():
    with socket.socket() as api, socket.socket() as mining:
        for handle in (api, mining):
            handle.bind(("127.0.0.1", 0))
        return api.getsockname()[1], mining.getsockname()[1]


def wait_for(description, test, *processes):
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        for child in processes:
            require(child.poll() is None, f"process exited while waiting for {description}")
        if test():
            return
        time.sleep(0.2)
    raise TimeoutError(f"timed out waiting for {description}")


class Node:
    def __init__(self, port):
        self.port = port

    def rpc(self, method, *, rejection=None, **params):
        request = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)) as conn:
            conn.request("POST", "/v0", json.dumps(request), {"Content-Type": "application/json"})
            response = conn.getresponse()
            require(response.status == 200, f"{method} returned {response.status}")
            payload = json.loads(response.read(1024 * 1024))
        require(payload["id"] == 1 and payload["jsonrpc"] == "2.0", "bad JSON-RPC envelope")
        if rejection:
            error = payload.get("error", {})
            require(error.get("message") == rejection and "result" not in payload,
                    f"expected {rejection}, got {error or 'success'}")
            return None
        require("error" not in payload, f"{method} failed: {payload.get('error')}")
        return payload["result"]

    def ready(self, scheme, cookie):
        if not cookie.is_file():
            return False
        try:
            network = self.rpc("spq_getNetwork")
        except ConnectionRefusedError:
            return False
        require(network["network_id"] == 42 and network["scheme"] == scheme
                and network["tx_format"] == "action", "unexpected devnet parameters")
        if os.environ.get("SPQ_NODE_COMMIT"):
            require(network["node_commit"] == os.environ["SPQ_NODE_COMMIT"], "wrong node revision")
        return True

    def account(self, address):
        return self.rpc("spq_getAccount", address=address)

    def submit(self, tx, children):
        digest = tx["hash"]
        result = self.rpc("spq_submitTransaction", transaction=tx["transaction"])
        require(result["hash"] == digest, "transaction hash disagrees with the node")
        require(result["status"] in ("included", "pool", "waiting"), "unexpected admission status")

        def included():
            status = self.rpc("spq_getTransactionStatus", hash=digest)
            return status["status"] == "included" and status["depth"] >= 1

        wait_for(digest, included, *children)
        print(f"  included {digest}", flush=True)


def exercise(node, case, children):
    sender = case["sender"]
    recipient = case["recipient"]
    wait_for("mining reward", lambda: int(node.account(sender)["balance"]) >= 1_000_000, *children)
    require(not node.account(recipient)["exists"], "unexpected recipient in genesis")
    damaged = bytearray.fromhex(case["first"]["transaction"][2:])
    damaged[-1] ^= 1
    node.rpc("spq_submitTransaction", transaction="0x" + damaged.hex(), rejection="INVALID_SIGNATURE")
    node.submit(case["first"], children)
    account = node.account(sender)
    require(account["nonce"] == 1 and account["config"]["in_force"]["key_hashes"] == [case["original"]],
            "declaration did not take effect")
    require(node.account(recipient)["balance"] == "123", "first transfer was not paid")
    node.submit(case["rotate"], children)
    account = node.account(sender)
    require(account["nonce"] == 2 and account["config"]["in_force"]["key_hashes"] == [case["rotated"]],
            "key rotation did not take effect")
    node.rpc("spq_submitTransaction", transaction=case["stale"]["transaction"], rejection="RULE_NOT_MET")
    node.submit(case["second"], children)
    require(node.account(recipient)["balance"] == "246", "second transfer was not paid")
    node.rpc("spq_submitTransaction", transaction=case["alert"]["transaction"],
             rejection="WATCHTOWER_NOT_ON_WHITELIST")
    require(node.account(sender)["nonce"] == 3, "wrong final nonce")


def scenario(devnet, case, cookie):
    scheme = case["scheme"]
    print(f"Testing {scheme}", flush=True)
    api, mining = ports()
    node = Node(api)
    with process(devnet, "run", "--producer", "1", "--network", "42",
                 "--scheme", scheme, "--funded-accounts", "2", "--api-listen", f"127.0.0.1:{api}",
                 "--mining-listen", f"127.0.0.1:{mining}", "--mining-cookie-file", cookie,
                 "--difficulty", "1000000", "--fixed-difficulty", "--block-interval-secs", "1") as producer:
        wait_for("devnet startup", lambda: node.ready(scheme, cookie), producer)
        with process(devnet, "miner", "--mining-rpc", f"http://127.0.0.1:{mining}",
                     "--mining-cookie-file", cookie, "--threads", "1",
                     "--reward-address", case["sender"]) as miner:
            exercise(node, case, (producer, miner))


def main():
    cases = [json.loads(line) for line in sys.stdin]
    require([c["scheme"] for c in cases] == [
        "SLH-DSA-SHA2-128s", "SLH-BLAKE2s-128s", "SLH-BLAKE2s-128f"
    ], "missing public devnet scenario")
    for case in cases:
        with tempfile.TemporaryDirectory() as tmp:
            scenario(sys.argv[1], case, Path(tmp) / "cookie")


if __name__ == "__main__":
    main()
