"""Assertions and transaction sequences for the public L1 devnet test."""

import time


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def wait_for(description, test, *processes, timeout=25, interval=0.2):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for child in processes:
            require(child.poll() is None, f"process exited while waiting for {description}")
        if test():
            return
        time.sleep(interval)
    raise TimeoutError(f"timed out waiting for {description}")


class Scenario:
    def __init__(self, node, wallet, children):
        self.node = node
        self.wallet = wallet
        self.children = children
        self.included = {}

    def send(self, sender, action, signer, *, rejection=None, damage=False):
        sequence = self.node.account(sender)["nonce"]
        history = self.included.setdefault(sender, [])
        require(sequence == len(history), "account nonce changed between actions")
        tx = self.wallet.sign(sender, sequence, action, signer)
        if damage:
            damaged = bytearray.fromhex(tx["transaction"][2:])
            damaged[-1] ^= 1
            self.node.rpc(
                "spq_submitTransaction",
                transaction="0x" + damaged.hex(),
                rejection="INVALID_SIGNATURE",
            )
            require(
                self.node.account(sender)["nonce"] == sequence, "bad signature consumed a nonce"
            )
        if rejection:
            self.node.rpc(
                "spq_submitTransaction", transaction=tx["transaction"], rejection=rejection
            )
            require(self.node.account(sender)["nonce"] == sequence, f"{rejection} consumed a nonce")
            return None
        self.node.submit(tx, self.children)
        account = self.node.account(sender)
        require(account["nonce"] == sequence + 1, "inclusion did not advance nonce by one")
        history.append(tx["hash"])
        return account

    def exercise(self):
        case = self.wallet.case
        sender, recipient = case["sender"], case["recipient"]
        wait_for(
            "mining reward",
            lambda: int(self.node.account(sender)["balance"]) >= 1_000_000,
            *self.children,
        )
        require(not self.node.account(recipient)["exists"], "unexpected recipient in genesis")
        payment = {"recipient": recipient, "amount": "123"}
        fund = {"recipient": case["guardian"], "amount": "250000"}
        account = self.send(sender, {"transfers": [payment, fund]}, "original", damage=True)
        require(
            account["config"]["in_force"]["key_hashes"] == [case["sender"]],
            "implicit account did not start with its own key",
        )
        require(self.node.account(recipient)["balance"] == "123", "first transfer was not paid")
        rotate = {"change_definition": {"key_hashes": [case["rotated"]]}}
        account = self.send(sender, rotate, "original")
        require(
            account["config"]["in_force"]["key_hashes"] == [case["rotated"]],
            "key rotation did not take effect",
        )
        self.send(sender, {"transfers": [payment]}, "original", rejection="RULE_NOT_MET")
        self.send(sender, {"transfers": [payment]}, "rotated")
        require(self.node.account(recipient)["balance"] == "246", "second transfer was not paid")
        self.send(sender, {"alert": 1}, "rotated", rejection="WATCHTOWER_NOT_ON_WHITELIST")
        self.exercise_guardian(payment)
        self.exercise_alerts()
        require(sum(map(len, self.included.values())) == 11, "missing included transaction")

    def exercise_guardian(self, payment):
        case = self.wallet.case
        sender, guardian = case["sender"], case["guardian"]
        require(
            self.node.account(guardian)["balance"] == "250000", "implicit account was not funded"
        )
        self.send(
            guardian, {"transfers": [{"recipient": case["recipient"], "amount": "17"}]}, "implicit"
        )
        protect = {
            "change_definition": {
                "guardian": guardian,
                "transfer_delay_seconds": 180,
                "owner_delay_seconds": 180,
                "recovery_delay_seconds": 180,
            }
        }
        active = self.send(sender, protect, "rotated")["config"]["in_force"]
        require(
            active["guardian"] == guardian and active["recovery_delay_seconds"] == 180,
            "guardian policy did not take effect",
        )
        self.send(sender, {"transfers": [payment]}, "rotated", rejection="SIGNER_SET_NOT_ALLOWED")
        before = self.send(sender, {"transfers": [payment]}, "both")["config"]["cancel_count"]
        delayed = self.included[sender][-1]
        require(self.node.delayed(delayed)["state"] == "waiting", "guarded transfer did not wait")
        require(
            self.node.account(case["recipient"])["balance"] == "263",
            "implicit payment missing or guarded payment released early",
        )
        recover = {"change_definition": {"key_hashes": [case["sender"]]}}
        config = self.send(sender, recover, "guardian")["config"]
        pending = config["pending_change"]
        require(
            config["transfers_blocked"] and not pending["due"],
            "recovery was not held for its delay",
        )
        require(
            pending["signer_set"] == "guardian"
            and pending["change"]["key_hashes"] == [case["sender"]]
            and config["in_force"]["key_hashes"] == [case["rotated"]],
            "unexpected pending or active keys",
        )
        require(
            config["cancel_count"] == before + 1,
            "recovery did not immediately cancel waiting transfers",
        )
        self.check_canceled(delayed)

        # An owner can replace a pending guardian recovery with an empty change.
        config = self.send(sender, {"change_definition": {}}, "rotated")["config"]
        pending = config["pending_change"]
        require(
            config["cancel_count"] == before + 2
            and pending["signer_set"] == "owner"
            and pending["change"] == {}
            and config["in_force"]["key_hashes"] == [case["rotated"]],
            "empty owner change did not supersede recovery",
        )

    def check_canceled(self, digest):
        status = self.node.delayed(digest)
        require(
            status["state"] == "dropped" and status["reason"] == "canceled",
            "transfer was not canceled by a configuration change",
        )

    def exercise_release(self):
        """Use two accounts so release and recovery run through the same block delays."""
        case = self.wallet.case
        sender, other = case["sender"], case["rotated"]
        wait_for(
            "mining reward",
            lambda: int(self.node.account(sender)["balance"]) >= 2_000_000,
            *self.children,
        )
        funding = [
            {"recipient": other, "amount": "850000"},
            {"recipient": case["guardian"], "amount": "250000"},
        ]
        self.send(sender, {"transfers": funding}, "original")
        guard = {
            "guardian": case["guardian"],
            "transfer_delay_seconds": 180,
            "owner_delay_seconds": 180,
            "recovery_delay_seconds": 180,
        }
        # The rotated key now controls both accounts, each with its own nonce.
        self.send(sender, {"change_definition": dict(guard, key_hashes=[other])}, "original")
        self.send(other, {"change_definition": guard}, "rotated")
        for account, amount in [(sender, "123"), (other, "678")]:
            payment = {"recipient": case["recipient"], "amount": amount}
            self.send(account, {"transfers": [payment]}, "both")
        paid, canceled = self.included[sender][-1], self.included[other][-1]
        for digest in (paid, canceled):
            require(self.node.delayed(digest)["state"] == "waiting", "transfer did not wait")
        require(self.node.account(case["recipient"])["balance"] == "0", "early release")
        recovery = {"change_definition": {"key_hashes": [sender]}}
        config = self.send(other, recovery, "guardian")["config"]
        require(config["transfers_blocked"], "recovery did not block transfers")
        self.check_canceled(canceled)
        self.wait_for_recovery(other, paid, canceled)
        change = {"change_definition": {"threshold": 1}}
        self.send(other, change, "rotated", rejection="RULE_NOT_MET")
        self.send(other, change, "original")
        require(sum(map(len, self.included.values())) == 7, "missing recovery transaction")

    def wait_for_recovery(self, account, paid, canceled):
        case = self.wallet.case
        pending = self.node.account(account)["config"]["pending_change"]
        due = pending["own_due_time"]
        require(due >= pending["requested_at"] + 180, "recovery delay is too short")

        def settled():
            config = self.node.account(account)["config"]
            # Use the node's block time. It can advance faster than the wall clock.
            active = config["timestamp"] >= due
            expected = case["sender"] if active else account
            require(config["in_force"]["key_hashes"] == [expected], "wrong key at recovery")
            require(config["transfers_blocked"] == (not active), "wrong transfer hold at recovery")
            return active and self.node.delayed(paid)["state"] == "released"

        print("Waiting for the guarded transfer and recovery at block time", due, flush=True)
        wait_for("release and recovery", settled, *self.children, timeout=300, interval=1)
        self.check_canceled(canceled)
        require(
            self.node.account(case["recipient"])["balance"] == "123",
            "settled balance must contain only the released payment",
        )

    def exercise_alerts(self):
        towers = self.node.rpc("spq_getNetwork")["delay_params"]["watchtowers"]
        require(len(towers) == 1, "expected one public genesis watchtower")
        address = towers[0]
        rotate = {"change_definition": {"key_hashes": [self.wallet.case["sender"]]}}
        self.send(address, rotate, "genesis")
        first = self.send(address, {"alert": 1}, "original")["alert"]
        require(
            first["level"] == 1 and first["expires_at"] > first["raised_at"], "wrong first alert"
        )
        self.send(address, {"alert": 1}, "original", rejection="ALERT_NOT_ABOVE_ACTIVE")
        last = self.send(address, {"alert": 3}, "original")["alert"]
        require(
            last["level"] == 3
            and last["raised_at"] == first["raised_at"]
            and last["expires_at"] > first["expires_at"],
            "alert did not escalate",
        )
