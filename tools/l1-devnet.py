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

    def ready(self, schemes, cookie):
        if not cookie.is_file():
            return False
        try:
            network = self.rpc("spq_getNetwork")
        except ConnectionRefusedError:
            return False
        require(network["network_id"] == 42 and network["schemes"] == schemes
                and network["tx_format"] == "action_v1", "unexpected devnet parameters")
        if os.environ.get("SPQ_NODE_COMMIT"):
            require(network["node_commit"] == os.environ["SPQ_NODE_COMMIT"], "wrong node revision")
        return True

    def account(self, address):
        account = self.rpc("spq_getAccount", address=address)
        sequence = account["nonce"]
        require(type(sequence) is int and 0 <= sequence < 2**64, "invalid account nonce")
        return account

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
            "network": "42", "sender": sender, "nonce": str(sequence),
            "price": "2", "priority": "1", "action": action,
            "signer_set": signer if signer in ("both", "guardian") else "owner",
        }
        wire = b""
        if signer == "genesis":
            key = list(bytes.fromhex(self.case["sender"][2:]))
            wire = run_tool(self.setup, ",".join(self.schemes), json.dumps(key), str(sequence))
        return json.loads(run_tool(*self.command, signer, json.dumps(request), data=wire))


class Scenario:
    def __init__(self, node, wallet, children):
        self.node = node
        self.wallet = wallet
        self.children = children
        self.included = {}

    def send(self, sender, action, signer, *, rejection=None, damage=False):
        sequence = self.node.account(sender)["nonce"]
        require(sequence == self.included.get(sender, 0), "account nonce changed between actions")
        tx = self.wallet.sign(sender, sequence, action, signer)
        if damage:
            damaged = bytearray.fromhex(tx["transaction"][2:])
            damaged[-1] ^= 1
            self.node.rpc("spq_submitTransaction", transaction="0x" + damaged.hex(),
                          rejection="INVALID_SIGNATURE")
            require(self.node.account(sender)["nonce"] == sequence, "bad signature consumed a nonce")
        if rejection:
            self.node.rpc("spq_submitTransaction", transaction=tx["transaction"], rejection=rejection)
            require(self.node.account(sender)["nonce"] == sequence, f"{rejection} consumed a nonce")
            return None
        self.node.submit(tx, self.children)
        account = self.node.account(sender)
        require(account["nonce"] == sequence + 1, "inclusion did not advance nonce by one")
        self.included[sender] = sequence + 1
        return account

    def exercise(self):
        case = self.wallet.case
        sender, recipient = case["sender"], case["recipient"]
        wait_for("mining reward", lambda: int(self.node.account(sender)["balance"]) >= 1_000_000,
                 *self.children)
        require(not self.node.account(recipient)["exists"], "unexpected recipient in genesis")
        payment = {"recipient": recipient, "amount": "123"}
        fund = {"recipient": case["guardian"], "amount": "250000"}
        account = self.send(sender, {"transfers": [payment, fund]}, "original", damage=True)
        require(account["config"]["in_force"]["key_hashes"] == [case["sender"]],
                "implicit account did not start with its own key")
        require(self.node.account(recipient)["balance"] == "123", "first transfer was not paid")
        rotate = {"change_definition": {"key_hashes": [case["rotated"]]}}
        account = self.send(sender, rotate, "original")
        require(account["config"]["in_force"]["key_hashes"] == [case["rotated"]],
                "key rotation did not take effect")
        self.send(sender, {"transfers": [payment]}, "original", rejection="RULE_NOT_MET")
        self.send(sender, {"transfers": [payment]}, "rotated")
        require(self.node.account(recipient)["balance"] == "246", "second transfer was not paid")
        self.send(sender, {"alert": 1}, "rotated", rejection="WATCHTOWER_NOT_ON_WHITELIST")
        self.exercise_guardian(payment)
        self.exercise_alerts()
        require(sum(self.included.values()) == 11, "missing included transaction")

    def exercise_guardian(self, payment):
        case = self.wallet.case
        sender, guardian = case["sender"], case["guardian"]
        require(self.node.account(guardian)["balance"] == "250000", "implicit account was not funded")
        self.send(guardian, {"transfers": [{"recipient": case["recipient"], "amount": "17"}]},
                  "implicit")
        protect = {"change_definition": {
            "guardian": guardian, "transfer_delay_seconds": 180,
            "owner_delay_seconds": 180, "recovery_delay_seconds": 180,
        }}
        active = self.send(sender, protect, "rotated")["config"]["in_force"]
        require(active["guardian"] == guardian and active["recovery_delay_seconds"] == 180,
                "guardian policy did not take effect")
        self.send(sender, {"transfers": [payment]}, "rotated", rejection="SIGNER_SET_NOT_ALLOWED")
        before = self.send(sender, {"transfers": [payment]}, "both")["config"]["cancel_count"]
        require(self.node.account(case["recipient"])["balance"] == "263",
                "implicit payment missing or guarded payment released early")
        recover = {"change_definition": {"key_hashes": [case["sender"]]}}
        config = self.send(sender, recover, "guardian")["config"]
        pending = config["pending_change"]
        require(config["transfers_blocked"] and not pending["due"],
                "recovery was not held for its delay")
        require(pending["signer_set"] == "guardian"
                and pending["change"]["key_hashes"] == [case["sender"]]
                and config["in_force"]["key_hashes"] == [case["rotated"]],
                "unexpected pending or active keys")
        require(config["cancel_count"] == before + 1,
                "recovery did not immediately cancel waiting transfers")

        # An owner can replace a pending guardian recovery with an empty change.
        config = self.send(sender, {"change_definition": {}}, "rotated")["config"]
        pending = config["pending_change"]
        require(config["cancel_count"] == before + 2
                and pending["signer_set"] == "owner" and pending["change"] == {}
                and config["in_force"]["key_hashes"] == [case["rotated"]],
                "empty owner change did not supersede recovery")

    def exercise_alerts(self):
        towers = self.node.rpc("spq_getNetwork")["delay_params"]["watchtowers"]
        require(len(towers) == 1, "expected one public genesis watchtower")
        address = towers[0]
        rotate = {"change_definition": {"key_hashes": [self.wallet.case["sender"]]}}
        self.send(address, rotate, "genesis")
        first = self.send(address, {"alert": 1}, "original")["alert"]
        require(first["level"] == 1 and first["expires_at"] > first["raised_at"], "wrong first alert")
        self.send(address, {"alert": 1}, "original", rejection="ALERT_NOT_ABOVE_ACTIVE")
        last = self.send(address, {"alert": 3}, "original")["alert"]
        require(last["level"] == 3 and last["raised_at"] == first["raised_at"]
                and last["expires_at"] > first["expires_at"], "alert did not escalate")


def scenario(devnet, miner_binary, wallet, cookie):
    print(f"Testing {wallet.case['scheme']} with guardian {wallet.case['guardian_scheme']}", flush=True)
    api, mining = ports()
    node = Node(api)
    with process(devnet, "run", "--producer", "1", "--network", "42",
                 "--scheme", ",".join(wallet.schemes), "--funded-accounts", "5", "--api-listen", f"127.0.0.1:{api}",
                 "--mining-listen", f"127.0.0.1:{mining}", "--mining-cookie-file", cookie,
                 "--difficulty", "1000000", "--fixed-difficulty", "--block-interval-secs", "1") as producer:
        wait_for("devnet startup", lambda: node.ready(wallet.schemes, cookie), producer)
        with process(miner_binary, "--mining-rpc", f"http://127.0.0.1:{mining}",
                     "--mining-cookie-file", cookie, "--threads", "1",
                     "--reward-address", wallet.case["sender"]) as miner:
            Scenario(node, wallet, (producer, miner)).exercise()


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
    cases = [(tag, tag, [name]) for tag, name in enumerate(schemes, start=1)]
    # Genesis account 2 is the watchtower. With all schemes it uses tag 3.
    cases.append((3, 4, schemes))
    for tag, guardian, allowed in cases:
        wallet = Wallet(signer, tag, guardian, allowed, setup)
        require(wallet.case["scheme"] == schemes[tag - 1]
                and wallet.case["guardian_scheme"] == schemes[guardian - 1], "wrong wallet schemes")
        with tempfile.TemporaryDirectory() as tmp:
            scenario(devnet, miner, wallet, Path(tmp) / "cookie")
    print("Four single-scheme networks and a mixed owner/guardian pair passed.")


if __name__ == "__main__":
    main()
