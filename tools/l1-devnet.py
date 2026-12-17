"""Run the public Starknet L1 node and check Krusty transactions on loopback."""

import contextlib
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

from l1_scenarios import Scenario, require, wait_for


@contextlib.contextmanager
def process(*args):
    # The miner logs every proof. Keep CI output focused on inclusion and
    # retain a bounded tail for diagnosing startup and admission failures.
    with tempfile.TemporaryFile() as log:
        command = [*args, "--run-secs", "420"]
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


class Node:
    def __init__(self, port):
        self.port = port

    def rpc(self, method, *, rejection=None, **params):
        request = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        with contextlib.closing(
            http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        ) as conn:
            conn.request("POST", "/v0", json.dumps(request), {"Content-Type": "application/json"})
            response = conn.getresponse()
            require(response.status == 200, f"{method} returned {response.status}")
            payload = json.loads(response.read(1024 * 1024))
        require(payload["id"] == 1 and payload["jsonrpc"] == "2.0", "bad JSON-RPC envelope")
        if rejection:
            error = payload.get("error", {})
            require(
                error.get("message") == rejection and "result" not in payload,
                f"expected {rejection}, got {error or 'success'}",
            )
            return None
        require("error" not in payload, f"{method} failed: {payload.get('error')}")
        return payload["result"]

    def ready(self, schemes, cookie):
        if not cookie.is_file():
            return False
        try:
            network = self.rpc("spq_getNetwork")
        except ConnectionRefusedError:
            return False
        require(
            network["network_id"] == 42
            and network["schemes"] == schemes
            and network["tx_format"] == "action_v1",
            "unexpected devnet parameters",
        )
        if os.environ.get("SPQ_NODE_COMMIT"):
            require(network["node_commit"] == os.environ["SPQ_NODE_COMMIT"], "wrong node revision")
        return True

    def account(self, address):
        account = self.rpc("spq_getAccount", address=address)
        sequence = account["nonce"]
        require(type(sequence) is int and 0 <= sequence < 2**64, "invalid account nonce")
        return account

    def delayed(self, digest):
        status = self.rpc("spq_getTransactionStatus", hash=digest)
        require(status["status"] == "included" and status["delayed"], "expected delayed transfer")
        return status["delayed"]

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


def run_tool(*args, data=b""):
    return subprocess.run(args, check=True, input=data, stdout=subprocess.PIPE, timeout=30).stdout


class Wallet:
    """Drive the same JSON construction API as the mobile and browser bindings."""

    def __init__(self, signer, tag, guardian, schemes, setup):
        self.command = [signer, str(tag), str(guardian)]
        self.schemes = schemes
        self.setup = setup
        self.case = json.loads(run_tool(*self.command, "wallet"))

    def sign(self, sender, sequence, action, signer):
        request = {
            "network": "42",
            "sender": sender,
            "nonce": str(sequence),
            "price": "2",
            "priority": "1",
            "action": action,
            "signer_set": signer if signer in ("both", "guardian") else "owner",
        }
        wire = b""
        if signer == "genesis":
            key = list(bytes.fromhex(self.case["sender"][2:]))
            wire = run_tool(self.setup, ",".join(self.schemes), json.dumps(key), str(sequence))
        return json.loads(run_tool(*self.command, signer, json.dumps(request), data=wire))


def scenario(devnet, miner_binary, wallet, cookie, exercise):
    print(
        f"Testing {wallet.case['scheme']} with guardian {wallet.case['guardian_scheme']}",
        flush=True,
    )
    api, mining = ports()
    node = Node(api)
    with process(
        devnet,
        "run",
        "--producer",
        "1",
        "--network",
        "42",
        "--scheme",
        ",".join(wallet.schemes),
        "--funded-accounts",
        "5",
        "--api-listen",
        f"127.0.0.1:{api}",
        "--mining-listen",
        f"127.0.0.1:{mining}",
        "--mining-cookie-file",
        cookie,
        "--difficulty",
        "1000000",
        "--fixed-difficulty",
        "--block-interval-secs",
        "1",
    ) as producer:
        wait_for("devnet startup", lambda: node.ready(wallet.schemes, cookie), producer)
        with process(
            miner_binary,
            "--mining-rpc",
            f"http://127.0.0.1:{mining}",
            "--mining-cookie-file",
            cookie,
            "--threads",
            "1",
            "--reward-address",
            wallet.case["sender"],
        ) as miner:
            exercise(Scenario(node, wallet, (producer, miner)))


def built_signer(messages):
    """Use Cargo's actual executable even with a custom target or build directory."""
    matches = []
    success = False
    for line in messages:
        message = json.loads(line)
        if message["reason"] == "build-finished":
            success = message["success"]
        elif message["reason"] == "compiler-artifact":
            target = message["target"]
            if target["name"] == "l1_devnet" and "example" in target["kind"]:
                matches.append(message["executable"])
    require(success and len(matches) == 1 and matches[0], "expected one successful l1_devnet build")
    return matches[0]


def main():
    devnet, miner, setup = sys.argv[1:]
    signer = built_signer(sys.stdin)
    schemes = ["SLH-DSA-SHA2-128s", "SLH-BLAKE2s-128s", "SLH-BLAKE2s-128f", "SLH-DSA-SHA2-128f"]
    cases = [(tag, tag, [name], Scenario.exercise) for tag, name in enumerate(schemes, start=1)]
    # Genesis account 2 is the watchtower. With all schemes it uses tag 3.
    cases.append((3, 4, schemes, Scenario.exercise))
    cases.append((1, 3, schemes, Scenario.exercise_release))
    for tag, guardian, allowed, exercise in cases:
        wallet = Wallet(signer, tag, guardian, allowed, setup)
        require(
            wallet.case["scheme"] == schemes[tag - 1]
            and wallet.case["guardian_scheme"] == schemes[guardian - 1],
            "wrong wallet schemes",
        )
        with tempfile.TemporaryDirectory() as tmp:
            scenario(devnet, miner, wallet, Path(tmp) / "cookie", exercise)
    print("Four single-scheme networks and two mixed owner/guardian pairs passed.")


if __name__ == "__main__":
    main()
