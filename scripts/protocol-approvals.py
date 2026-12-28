"""Approval fixture oracle for check-protocol.py. No production authorization."""

import ipaddress
import json
from datetime import datetime
from typing import NamedTuple


SENDERS = {
    "approval.review": "server", "approval.withdrawn": "server",
    "approvals.synced": "server", "approval.result": "server",
    "approval.dispatched": "client", "approval.decision": "client",
}
SECOND = 10**9


class Commit(NamedTuple):
    version: int
    target: str
    bound: int | None


def instant(text):
    whole, _, fraction = text[:-1].partition(".")
    delta = datetime.strptime(whole, "%Y-%m-%dT%H:%M:%S") - datetime(1970, 1, 1)
    return (delta.days * 86400 + delta.seconds) * SECOND + int(fraction.ljust(9, "0"))


def require(condition):
    if not condition:
        raise ValueError("invalid review")


def valid_target(target, device, backend, override, continuous):
    ip = ipaddress.ip_address(target["source"])
    require(str(ip) == target["source"] and not getattr(ip, "ipv4_mapped", None))
    start = instant(target["requested_at"])
    last = instant(target["last_activity_at"])
    require(start <= last)
    actions = target["actions"]
    if target["state"] == "pending":
        if target["expires_at"] is not None:
            require(last < instant(target["expires_at"]))
        return
    decided = instant(target["decided_at"])
    require(start <= decided)
    origin = target["origin"]
    own = origin != "local" and origin["backend_id"] == backend
    require(not actions or (continuous and (override or own)))
    budget = target["spent_permits"] + target["remaining_permits"]
    require(budget <= 255)
    if target["state"] == "approved":
        require(budget == device["volumes"])
        require(0 < instant(target["grant_expires_at"]) - decided <= 120 * SECOND)
        require(origin != "local" or not target["suspended"])
    elif "approve" in actions:
        require(target["recent"] and budget == device["volumes"])


def validate_review(msg, backend, override, continuous):
    targets = msg["targets"]
    terminal = msg["terminal"]
    ids = {t["target_id"] for t in targets}
    require(len(ids) == len(targets) and (targets or terminal))
    if terminal:
        require(terminal["target_id"] not in ids)
        instant(terminal["ended_at"])
    for t in targets:
        valid_target(t, msg["device"], backend, override, continuous)
    pending = [t for t in targets if t["state"] == "pending"]
    grants = [t for t in targets if t["state"] == "approved"]
    denied = [t for t in targets if t["state"] == "denied"]
    blocked = {t["source"] for t in denied}
    require(len(pending) <= 8 and len(grants) <= 1 and len(blocked) == len(denied) <= 64)
    require(not (pending and grants))
    require(len({(t["source"], t["key_id"]) for t in pending}) == len(pending))
    require(not any(t["source"] in blocked for t in pending + grants))
    require(not grants or not any("approve" in t["actions"] for t in denied))
    notice = msg["notice"]
    require(bool(pending) == bool(notice))
    if notice:
        require(not notice["acknowledged"] or notice["attempts"] > 0)
    if msg["delivery"] == "notify":
        require(notice and notice["attempts"] > 0 and not notice["acknowledged"])


def identity(target):
    return (target["source"], target["key_id"], target["requested_at"])


def transition(old, new):
    require(new["review_version"] >= old["review_version"])
    before = {t["target_id"]: t for t in old["targets"]}
    after = {t["target_id"]: t for t in new["targets"]}
    same = new["review_version"] == old["review_version"]
    if same:
        require(before.keys() == after.keys())
    for key in before.keys() & after.keys():
        a, b = before[key], after[key]
        require(identity(a) == identity(b) and a["target_version"] <= b["target_version"])
        if same:
            require(a["target_version"] == b["target_version"])
        if a["state"] == b["state"] == "pending":
            require(a["expires_at"] == b["expires_at"])
        if a["state"] == b["state"] == "approved":
            require(a["grant_expires_at"] == b["grant_expires_at"])
        if a["target_version"] == b["target_version"]:
            for field in ("state", "spent_permits", "remaining_permits", "origin", "decided_at"):
                require(a.get(field) == b.get(field))
        require(a.get("spent_permits", 0) <= b.get("spent_permits", 0))


class Session:
    """One recipient; concurrent commits arrive as ordered server snapshots."""

    def __init__(self, corpus, case, committed):
        self.committed = committed
        self.backend = case.get("backend_id", corpus["backend_id"])
        self.session = corpus["session_id"]
        self.override = case.get("override", False)
        self.continuous = case.get("continuous", True)
        self.capabilities = case.get("capabilities", ["approval"])
        self.now = instant(corpus["now"])
        self.elapsed = 0
        self.skew = case.get("clock_error_seconds")
        self.scoped = case.get("scoped", True)
        self.notices = {}
        self.reset()

    def reset(self):
        self.synced = False
        self.reviews = {}
        self.sent = set()
        self.results = {}
        self.decisions = set()

    def event(self, name, value):
        if name == "reconnect":
            require(value != self.session)
            self.session = value
            self.reset()
        elif name == "elapsed":
            require(value >= 0)
            self.now += value * SECOND
            self.elapsed += value * SECOND
        elif name == "clock-rollback":
            self.now -= value * SECOND
            self.skew = None
        elif name == "scope":
            self.scoped = value
        elif name in ("suspend", "revoke"):
            self.reset()
            return "access_lost"
        else:
            raise KeyError(name)
        return "ok"

    def review(self, msg):
        validate_review(msg, self.backend, self.override, self.continuous)
        device = msg["device"]["id"]
        old = self.reviews.get(device)
        commit = self.committed.get(device)
        require(self.scoped and (not commit or msg["review_version"] > commit.version))
        if not self.synced:
            require(not old and msg["delivery"] == "reconcile")
        else:
            require(msg["delivery"] != "reconcile")
        if old:
            transition(old, msg)
            pending = {t["target_id"] for t in old["targets"] if t["state"] == "pending"}
            if any(t["state"] == "pending" and t["target_id"] in pending for t in msg["targets"]):
                require(old["notice"]["id"] == msg["notice"]["id"])
        if commit and commit.bound is not None:
            for target in msg["targets"]:
                if target["state"] == "approved" and target["target_id"] == commit.target:
                    require(instant(target["grant_expires_at"]) <= commit.bound)
        notice = msg["notice"]
        if notice:
            key = (device, notice["id"])
            attempts, ack, at = self.notices.get(key, (0, False, None))
            if msg["delivery"] == "notify":
                require(not ack and notice["attempts"] == attempts + 1)
                require(at is None or self.elapsed - at >= 10 * SECOND)
                self.sent.add(key)
                at = self.elapsed
            else:
                require(notice["attempts"] >= attempts and (not ack or notice["acknowledged"]))
            self.notices[key] = (notice["attempts"], notice["acknowledged"], at)
        self.reviews[device] = msg
        return "ok"

    def decision(self, msg):
        device = msg["device_id"]
        review = self.reviews.get(device)
        cap = instant(msg["grant_not_after"]) if "grant_not_after" in msg else None
        if not self.scoped or not review:
            return "unavailable"
        commit = self.committed.get(device)
        if (msg["session_id"] != self.session or msg["review_version"] != review["review_version"]
                or (commit and msg["review_version"] <= commit.version) or msg["decision_id"] in self.decisions):
            return "stale"
        target = next((t for t in review["targets"] if t["target_id"] == msg["target_id"]), None)
        if not target or target["target_version"] != msg["target_version"]:
            return "stale"
        if msg["decision"] not in target["actions"]:
            return "unavailable"
        if target["state"] == "pending":
            end = instant(target["last_activity_at"]) + 120 * SECOND
            if target["expires_at"]:
                end = min(end, instant(target["expires_at"]))
            if self.now >= end:
                return "expired"
        if target["state"] == "approved" and self.now >= instant(target["grant_expires_at"]):
            return "expired"
        if target["state"] == "denied" and msg["decision"] == "approve":
            if self.now >= instant(target["last_activity_at"]) + 120 * SECOND:
                return "unavailable"
        if cap is not None and ("bounded-grant" not in self.capabilities or self.skew is None or
                                review["device"]["volumes"] != 1 or target["state"] != "pending" or
                                cap <= self.now + self.skew * SECOND):
            return "invalid_bound"
        if msg["decision"] == "deny" and sum(t["state"] == "denied" for t in review["targets"]) == 64:
            return "capacity"
        # Both sessions see the commit even before either receives a new snapshot.
        bound = cap - self.skew * SECOND if cap is not None else None
        self.committed[device] = Commit(review["review_version"], msg["target_id"], bound)
        return "accepted"

    def receive(self, sender, msg):
        kind = msg["type"]
        if sender != SENDERS[kind] or "approval" not in self.capabilities:
            return "unexpected_message"
        if kind == "approvals.synced":
            if self.synced:
                return "unexpected_message"
            self.synced = True
        elif kind == "approval.review":
            return self.review(msg)
        elif not self.synced:
            return "unexpected_message"
        elif kind == "approval.withdrawn":
            require(self.reviews.pop(msg["device_id"], None))
        elif kind == "approval.dispatched":
            key = (msg["device_id"], msg["notice_id"])
            review = self.reviews.get(key[0])
            if (not self.scoped or msg["session_id"] != self.session or key not in self.sent or
                    not review or not review["notice"] or review["notice"]["id"] != key[1]):
                return "ignored"
            attempts, _, at = self.notices[key]
            self.notices[key] = (attempts, True, at)
        elif kind == "approval.decision":
            if msg["decision_id"] in self.results or any(
                    device == msg["device_id"] for device, _ in self.results.values()):
                return "unexpected_message"
            result = self.decision(msg)
            self.decisions.add(msg["decision_id"])
            self.results[msg["decision_id"]] = (msg["device_id"], result)
            return result
        elif kind == "approval.result":
            pending = self.results.pop(msg["decision_id"], None)
            require(pending and pending[1] == msg["status"])
        return "ok"


def verify(directory, validators, decode):
    corpus = decode((directory / "approvals.json").read_text(encoding="utf-8"))
    messages = corpus["messages"]
    raw = (directory / "approval-max.json").read_bytes().removesuffix(b"\n")
    messages["maximum"] = decode(raw.decode())
    targets = messages["maximum"]["targets"]
    require(len(targets) == 72 and sum(t["state"] == "pending" for t in targets) == 8)
    covered, used = set(), set()
    for name, case in corpus["transcripts"].items():
        committed = {}
        session = Session(corpus, case, committed)
        if "peer" in case:
            peer = Session(corpus, case["peer"], committed)
            peer.session = case["peer"]["session_id"]
            require(peer.backend != session.backend and peer.session != session.session)
        for sender, key, expected in case["steps"]:
            recipient = session
            if sender.startswith("peer-"):
                require("peer" in case)
                recipient = peer
                sender = sender.removeprefix("peer-")
            if sender == "fixture":
                actual = recipient.event(*key)
            else:
                used.add(key)
                msg = messages[key]
                kind = msg["type"]
                if len(json.dumps(msg, separators=(",", ":")).encode()) > 65536:
                    actual = "oversize"
                elif not validators[kind].is_valid(msg):
                    actual = "invalid_message"
                else:
                    try:
                        actual = recipient.receive(sender, msg)
                    except ValueError:
                        actual = "invalid_message"
                    if actual in ("ok", "accepted"):
                        covered.add(kind)
            if expected != actual:
                raise ValueError(f"{name}: {key} got {actual}, want {expected}")
    if used != messages.keys() or covered != SENDERS.keys() or len(raw) > 65536:
        raise ValueError("incomplete approval corpus")
    print(f"Maximum review: {len(raw)} bytes")
    return len(corpus["transcripts"])
