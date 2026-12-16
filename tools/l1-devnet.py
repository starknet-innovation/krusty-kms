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
    # The miner logs every proof. Keep CI output focused on inclusion and
    # retain a bounded tail for diagnosing startup and admission failures.
    with tempfile.TemporaryFile() as log:
        command = [*args, "--run-secs", "120"]
        with subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=log) as child:
            try:
                yield child
            except Exception:
                start = max(0, os.fstat(log.fileno()).st_size - 4096)
                tail = os.pread(log.fileno(), 4096, start)
                print(tail.decode(errors="replace"), file=sys.stderr)
                raise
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
    require(node.account(sender)["nonce"] == 3, "rejected alert consumed a nonce")
    exercise_guardian(node, case, children)
    exercise_alerts(node, case["watchtower"], children)


def exercise_guardian(node, case, children):
    sender, guardian = case["sender"], case["guardian"]
    require(node.account(guardian)["balance"] == "250000", "implicit account was not funded")
    node.submit(case["implicit"], children)
    require(node.account(guardian)["nonce"] == 1, "wrong implicit account nonce")
    node.submit(case["protect"], children)
    active = node.account(sender)["config"]["in_force"]
    require(active["guardian"] == guardian and active["recovery_delay_seconds"] == 180,
            "guardian policy did not take effect")
    node.rpc("spq_submitTransaction", transaction=case["alone"]["transaction"],
             rejection="SIGNER_SET_NOT_ALLOWED")
    node.submit(case["both"], children)
    require(node.account(case["recipient"])["balance"] == "263",
            "implicit payment missing or guarded payment released early")
    before = node.account(sender)["config"]["cancel_count"]
    node.submit(case["recover"], children)
    account = node.account(sender)
    config = account["config"]
    pending = config["pending_change"]
    require(account["nonce"] == 6 and config["transfers_blocked"] and not pending["due"],
            "recovery was not held for its delay")
    require(pending["signer_set"] == "guardian"
            and pending["change"]["key_hashes"] == [case["original"]]
            and config["in_force"]["key_hashes"] == [case["rotated"]],
            "unexpected pending or active keys")
    require(config["cancel_count"] == before + 1,
            "recovery did not immediately cancel waiting transfers")

    # An owner can replace a pending guardian recovery with an empty change.
    node.submit(case["cancel"], children)
    account = node.account(sender)
    config = account["config"]
    pending = config["pending_change"]
    require(account["nonce"] == 7 and config["cancel_count"] == before + 2
            and pending["signer_set"] == "owner" and pending["change"] == {}
            and config["in_force"]["key_hashes"] == [case["rotated"]],
            "empty owner change did not supersede recovery")


def exercise_alerts(node, tower, children):
    address = tower["address"]
    node.submit(tower["setup"], children)
    node.submit(tower["low"], children)
    first = node.account(address)["alert"]
    require(first["level"] == 1 and first["expires_at"] > first["raised_at"], "wrong first alert")
    node.rpc("spq_submitTransaction", transaction=tower["repeat"]["transaction"],
             rejection="ALERT_NOT_ABOVE_ACTIVE")
    node.submit(tower["high"], children)
    record = node.account(address)
    last = record["alert"]
    require(record["nonce"] == 3 and last["level"] == 3
            and last["raised_at"] == first["raised_at"]
            and last["expires_at"] > first["expires_at"], "alert did not escalate")


def scenario(devnet, case, cookie):
    scheme = case["scheme"]
    print(f"Testing {scheme}", flush=True)
    api, mining = ports()
    node = Node(api)
    with process(devnet, "run", "--producer", "1", "--network", "42",
                 "--scheme", scheme, "--funded-accounts", "5", "--api-listen", f"127.0.0.1:{api}",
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
    print("All three schemes passed inclusion, account, guardian and alert checks.")


if __name__ == "__main__":
    main()
