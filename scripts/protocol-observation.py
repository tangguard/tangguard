"""Replay v1 observation frames against the fixture's committed boundaries."""

import base64
import hashlib
import ipaddress
import json


SENDERS = {
    "device": "server", "device.added": "server", "device.updated": "server",
    "device.removed": "server", "device.maintenance": "server",
    "events.subscribe": "client", "events.unsubscribe": "client",
    "events.result": "server", "event": "server", "event.gap": "server",
}


def require(ok):
    if not ok:
        raise ValueError("inconsistent observation")


def tag(welcome, devices):
    data = ["tangguard.v1", welcome["installation_id"], welcome["backend_id"],
            [devices[key] for key in sorted(devices)]]
    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")
    return base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def maintenance(status, instant):
    for role in ("signing", "exchange"):
        if status[role]["due_at"] is not None:
            instant(status[role]["due_at"])
    retained = status["retained_exchange_count"]
    due = status["review_due_count"]
    earliest = status["earliest_review_at"]
    if due is not None:
        require(due <= retained)
    if earliest is not None:
        require(retained > 0)
        instant(earliest)
    elif retained:
        require(due is None)


class Session:
    def __init__(self, welcome, cache, instant):
        self.welcome = welcome
        self.instant = instant
        self.devices = {}
        self.high = welcome["current_event_id"]
        self.pending = None
        self.withdrawn = set()
        self.subscriptions = {}
        self.seen = {}
        if cache is not None:
            self.devices = {d["id"]: d for d in cache}
            require(len(self.devices) == len(cache) <= 1024)
            self.synced()

    def synced(self):
        require(tag(self.welcome, self.devices) == self.welcome["inventory_etag"])

    def receive(self, sender, msg, state, size):
        kind = msg["type"]
        phases = ("active",)
        if kind == "device":
            phases = ("inventory",)
        elif kind in ("device.added", "device.updated", "device.removed"):
            phases = ("ready", "active")
        if sender != SENDERS[kind] or state not in phases:
            return "unexpected_message"
        if kind in ("device", "device.added", "device.updated"):
            device = msg["device"]
            key = device["id"]
            rights = device["permissions"]
            require(size <= 1024 and (key in self.devices) == (kind == "device.updated"))
            require(not rights["allow_override"] or rights["respond"])
            require(not rights["respond"] or device["approval"] == "required")
            if kind == "device.added":
                require(msg["current_event_id"] >= self.welcome["current_event_id"])
                self.high = max(self.high, msg["current_event_id"])
            self.devices[key] = device
            require(len(self.devices) <= 1024)
        elif kind == "device.removed":
            key = msg["device_id"]
            require(self.devices.pop(key, None))
            self.subscriptions.pop(key, None)
            if self.pending:
                self.withdrawn.add(key)
        elif kind == "device.maintenance":
            require(msg["device_id"] in self.devices)
            maintenance(msg["key_maintenance"], self.instant)
        elif kind in ("events.subscribe", "events.unsubscribe"):
            if self.pending:
                return "unexpected_message"
            self.pending = msg
        elif kind == "events.result":
            if not self.pending:
                return "unexpected_message"
            self.result(msg)
        else:
            self.event(msg)
        return state

    def result(self, msg):
        op = msg["operation"]
        batch = self.pending["devices"]
        require(self.pending["type"] == "events." + op and set(batch) == msg["devices"].keys())
        boundary = msg.get("current_event_id")
        require((boundary is not None) == ("subscribed" in msg["devices"].values()))
        if boundary is not None:
            require(boundary >= self.high)
            self.high = boundary
        for key, status in msg["devices"].items():
            if key not in self.devices or key in self.withdrawn:
                require(status == "unavailable")
            elif op == "unsubscribe":
                removed = self.subscriptions.pop(key, None)
                require(status == ("unsubscribed" if removed else "unavailable"))
            elif key in self.subscriptions:
                require(status == "already_subscribed")
            elif status == "cursor_ahead":
                require(batch[key] is not None and batch[key] > self.high)
            else:
                require(status == "subscribed")
                start = boundary if batch[key] is None else batch[key]
                require(start <= boundary)
                self.subscriptions[key] = (start, boundary)
        self.pending = None
        self.withdrawn.clear()

    def event(self, msg):
        key = msg["device_id"]
        require(key in self.subscriptions)
        position, boundary = self.subscriptions[key]
        if msg["type"] == "event.gap":
            if msg["reason"] == "recording":
                return
            require(position == msg["requested_after"])
            number = msg["discarded_through"]
        else:
            number = msg["event_id"]
            require(msg["replayed"] == (number <= boundary))
            self.instant(msg["occurred_at"])
            ip = ipaddress.ip_address(msg["source"])
            require(str(ip) == msg["source"] and not getattr(ip, "ipv4_mapped", None))
            require(self.seen.setdefault(number, key) == key)
        require(number > position)
        self.high = max(self.high, number)
        self.subscriptions[key] = (number, boundary)


def checkpoints(corpus):
    """Local consumer cases, separate from the server's per-session positions."""
    for name, case in corpus["consumers"].items():
        saved = {}
        stream = None
        for key, expected in case["steps"]:
            msg = corpus["messages"][key]
            if msg["type"] == "welcome":
                if stream is not None and stream != msg["stream_id"]:
                    actual = "reset"
                    saved.clear()
                else:
                    stream = msg["stream_id"]
                    for device in case["devices"]:
                        boundary = msg["current_event_id"]
                        initial = (0, boundary) if case.get("import") else (boundary, 0)
                        saved.setdefault(device, initial)
                    actual = {k: pos for k, (pos, _) in saved.items()}
            elif msg["type"] == "event":
                device = msg["device_id"]
                pos, suppress = saved[device]
                number = msg["event_id"]
                if number <= pos:
                    actual = "duplicate"
                else:
                    actual = "import" if number <= suppress else "deliver"
                    saved[device] = (number, suppress)
            else:
                raise ValueError(key)
            if actual != expected:
                raise ValueError(f"{name}: {key} got {actual}, want {expected}")


def fleet(corpus, validators, instant):
    welcome = dict(corpus["messages"]["observer"], inventory_etag=corpus["fleet_etag"])
    session = Session(welcome, None, instant)

    def frame(sender, msg, state):
        validators[msg["type"]].validate(msg)
        size = len(json.dumps(msg, separators=(",", ":")).encode())
        require(size <= 65536 and session.receive(sender, msg, state, size) == state)

    for i in range(1024):
        key = base64.urlsafe_b64encode(i.to_bytes(16, "big")).decode().rstrip("=")
        device = dict(corpus["messages"]["host"]["device"], id=key, name=f"{i:063d}")
        frame("server", dict(type="device", device=device), "inventory")
    session.synced()
    ids = list(session.devices)
    for offset in range(0, 1024, 128):
        batch = ids[offset:offset + 128]
        frame("client", dict(type="events.subscribe", devices=dict.fromkeys(batch, None)), "active")
        frame("server", dict(type="events.result", operation="subscribe",
                             devices=dict.fromkeys(batch, "subscribed"), current_event_id=1052), "active")
    require(len(session.subscriptions) == 1024)
    extra = dict(corpus["messages"]["add"], device=dict(device, id="_" * 21 + "w", name="extra"))
    try:
        frame("server", extra, "active")
    except ValueError:
        return
    raise ValueError("accepted device 1025")
