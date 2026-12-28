"""Replay TG-008 fixtures locally, without network schema resolution."""

import base64
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import runpy

from jsonschema import Draft202012Validator
from referencing import Registry, Resource


ROOT = Path(__file__).resolve().parents[1]
BASE = "https://tangguard.invalid/protocol/v1/"
APPROVALS = runpy.run_path(str(ROOT / "scripts/protocol-approvals.py"))
OBSERVATION = runpy.run_path(str(ROOT / "scripts/protocol-observation.py"))
SENDER = {"hello": "client", "welcome": "server", "devices.synced": "server", "ready": "client"}
MAINTENANCE = {
    "renewal.request": "server", "renewal.csr": "client", "renewal.issued": "server",
    "renewal.confirm": "client", "renewal.confirmed": "server",
    "trust.update": "server", "trust.acknowledge": "client",
}
CLOSE = {
    "invalid_message": 1008, "unsupported_version": 1002, "unexpected_message": 1002,
    "timeout": 1008, "access_lost": 1008, "credential_mismatch": 1008,
    "overloaded": 1013, "internal_error": 1011,
}


def reject(value):
    raise ValueError("invalid number")


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def decode(text):
    return json.loads(text, object_pairs_hook=unique, parse_float=reject,
                      parse_int=lambda s: reject(s) if s.startswith("-") else int(s),
                      parse_constant=reject)


def check_tree(value, depth=0):
    if isinstance(value, str):
        value.encode("utf-8")  # Reject escaped lone surrogates.
    elif isinstance(value, (list, dict)):
        if depth >= 16:
            raise ValueError("too deep")
        if isinstance(value, dict):
            for key in value:
                check_tree(key)
            value = value.values()
        for item in value:
            check_tree(item, depth + 1)


def schemas():
    docs = {}
    registry = Registry()
    for path in (ROOT / "schemas/protocol/v1").glob("*.schema.json"):
        doc = decode(path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(doc)
        if doc["$id"] != BASE + path.name:
            raise ValueError(path)
        registry = registry.with_resource(doc["$id"], Resource.from_contents(doc))
        docs[path.name.removesuffix(".schema.json")] = doc
    expected = set(SENDER) | set(MAINTENANCE) | set(APPROVALS["SENDERS"]) | set(OBSERVATION["SENDERS"])
    if set(docs) != expected | {"common", "error", "pairing"}:
        raise ValueError("unexpected schema inventory")
    return {name: Draft202012Validator(doc, registry=registry)
            for name, doc in docs.items() if name != "common"}


def payload(item):
    if isinstance(item, str):
        return item.encode()
    if item.keys() == {"hex"}:
        return bytes.fromhex(item["hex"])
    if item.keys() != {"text", "pad"} or not len(item["text"].encode()) <= item["pad"] <= 65537:
        raise ValueError("invalid padding fixture")
    return item["text"].encode().ljust(item["pad"])


def fatal(code):
    return ["closed", code, CLOSE[code]]


def receive(sender, data, state, validators, paired, offer, covered, credentials):
    if len(data) > 65536:
        return ["closed", "oversize", 1009]
    try:
        text = data.decode()
    except UnicodeDecodeError:
        return ["closed", "utf8", 1007]
    try:
        msg = decode(text)
        check_tree(msg)
    except (ValueError, RecursionError):
        return fatal("invalid_message")
    kind = msg.get("type") if isinstance(msg, dict) else None
    if not isinstance(kind, str) or kind not in validators or kind == "pairing":
        return fatal("invalid_message")
    if kind in ("hello", "welcome") and type(msg.get("version")) is int and msg["version"] != 1:
        return fatal("unsupported_version")
    if not validators[kind].is_valid(msg):
        return fatal("invalid_message")
    if kind == "error":
        covered.add(kind)
        return fatal(msg["code"])
    if kind in OBSERVATION["SENDERS"]:
        if "observer" not in offer:
            return fatal("unexpected_message")
        try:
            result = offer["observer"].receive(sender, msg, state, len(data))
        except ValueError:
            return fatal("invalid_message")
        if result in CLOSE:
            return fatal(result)
        covered.add(kind)
        return [result]
    if kind in APPROVALS["SENDERS"]:
        if state != "active" or "approvals" not in offer:
            return fatal("unexpected_message")
        try:
            result = offer["approvals"].receive(sender, msg)
        except ValueError:
            return fatal("invalid_message")
        return fatal(result) if result in CLOSE else ["active"]
    if kind in MAINTENANCE:
        expected = {"renewal.confirm": "confirm", "renewal.confirmed": "confirming"}.get(kind, "active")
        if sender != MAINTENANCE[kind] or state != expected:
            return fatal("unexpected_message")
        try:
            result = credentials.message(msg)
        except ValueError:
            return fatal("invalid_message")
        if len(result) == 1:
            covered.add(kind)
        return result
    expected = "inventory" if kind == "devices.synced" else kind
    if sender != SENDER[kind] or state != expected:
        return fatal("unexpected_message")
    if kind == "hello":
        covered.add(kind)
        offer.update(msg)
        return ["welcome"]
    if kind == "welcome":
        if not set(msg["capabilities"]).issubset(offer["capabilities"]):
            return fatal("unexpected_message")
        if any(msg[key] != paired[key] for key in ("installation_id", "backend_id")):
            return fatal("access_lost")
        if "approval" in msg["capabilities"]:
            context = dict(msg, now=credentials.now.strftime("%Y-%m-%dT%H:%M:%SZ"))
            offer["approvals"] = APPROVALS["Session"](context, msg, {})
        covered.add(kind)
        if "observe" in msg["capabilities"]:
            hit = msg["inventory_etag"] == offer.get("inventory_etag")
            cache = offer.get("cache", []) if hit else None
            offer["observer"] = OBSERVATION["Session"](msg, cache, APPROVALS["instant"])
            if not hit:
                return ["inventory"]
        return ["ready"]
    if kind == "devices.synced":
        try:
            offer["observer"].synced()
        except ValueError:
            return fatal("invalid_message")
    covered.add(kind)
    return ["active" if kind == "ready" else "ready"]


def encode(blob):
    return base64.urlsafe_b64encode(blob).decode().rstrip("=")


def unpad(text, limit=8192):
    raw = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    if not raw or len(raw) > limit or encode(raw) != text:
        raise ValueError("noncanonical or oversized segment")
    return raw


def deadline(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def origin(value):
    match = re.fullmatch(r"wss://(\[[0-9a-fA-F:.]+\]|[a-zA-Z0-9.-]+)(?::([1-9][0-9]{0,4}))?", value)
    if not match or int(match[2] or 443) > 65535:
        return False
    host = match[1]
    if host.startswith("["):
        return ipaddress.IPv6Address(host[1:-1]).ipv4_mapped is None
    if re.fullmatch("[0-9.]+", host):
        return str(ipaddress.IPv4Address(host)) == host
    return len(host) <= 253 and all(re.fullmatch("[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part)
                                    for part in host.split("."))


def transfer(text, file, paired, public, schema, now):
    if file:
        text = text.removesuffix("\r\n" if text.endswith("\r\n") else "\n")
    request = text.startswith("tgcsr1_")
    prefix = "tgcsr1_" if request else "tgpair1_"
    if len(text) > (11000 if request else 35000) or not text.startswith(prefix):
        return "framing"
    body, _, checksum = text.rpartition(".")
    parts = body[len(prefix):].split(".")
    if len(parts) not in ((1,) if request else (3, 4)) or not all(parts):
        return "framing"
    if not text.isascii() or hashlib.sha256(body.encode()).hexdigest() != checksum:
        return "checksum"
    try:
        if request:
            unpad(parts[0])
            return "ok" if parts[0] == public["csr"] else "credential"
        meta = decode(unpad(parts[0], 1024).decode())
        check_tree(meta)
        if not schema.is_valid(meta) or not origin(meta["origin"]):
            return "metadata"
        if not re.fullmatch("[a-z][a-z0-9_-]{0,62}", meta["alias"]):
            return "metadata"
        if ("retire_at" in meta) != (len(parts) == 4):
            return "metadata"
        if len(parts) == 4 and (deadline(meta["retire_at"]) <= now or meta["generation"] == 2**63 - 1):
            return "metadata"
        if any(meta[k] != v for k, v in paired.items()) or meta["alias"] != "homeassistant":
            return "identity"
        for segment in parts[1:]:
            unpad(segment)
    except (ValueError, RecursionError):
        return "encoding"
    # Match the fixed repair identity and key/issuer relationships checked in Go.
    expected = [public[k] for k in ("leaf", "anchor", "successor")]
    if meta["generation"] != 1 or parts[1:] != expected[:len(parts) - 1]:
        return "credential"
    return "ok"


class Credentials:
    """Model the fixture's single registration across fresh TLS sessions."""

    def __init__(self, public, now):
        self.public = public
        self.now = now
        self.request = self.issued = self.update = None
        self.saved_leaf = self.saved_anchor = self.ack = self.promoted = False
        self.requested = self.submitted = False

    def event(self, state, key):
        if key == "save-anchor" and state == "active" and self.update:
            self.saved_anchor = True
        elif key == "save-leaf" and state == "active" and self.issued:
            self.saved_leaf = True
        elif key == "reconnect-old":
            self.requested = self.submitted = False
            return fatal("access_lost") if self.promoted else ["hello"]
        elif key == "reconnect-new" and self.saved_leaf:
            return ["confirm"]
        elif key == "expire" and self.request:
            self.now = deadline(self.request["expires_at"])
        elif key in ("revoke", "suspend"):
            return fatal("access_lost")
        else:
            raise ValueError(f"invalid model event: {key}")
        return [state]

    def message(self, msg):
        kind = msg["type"]
        mismatch = fatal("credential_mismatch")
        for field in ("anchor", "csr", "leaf"):
            if field in msg:
                unpad(msg[field])
        if kind == "trust.update":
            if (deadline(msg["retire_at"]) <= self.now or msg["generation"] != 2 or
                    msg["anchor"] != self.public["successor"] or self.update not in (None, msg)):
                return mismatch
            self.update = msg
        elif kind == "trust.acknowledge":
            if not self.saved_anchor:
                return fatal("unexpected_message")
            if msg["generation"] != self.update["generation"] or msg["fingerprint"] != self.pin("successor"):
                return mismatch
            self.ack = True
        elif kind == "renewal.request":
            seconds = (deadline(msg["expires_at"]) - self.now).total_seconds()
            if self.promoted:
                return mismatch
            if (not 0 < seconds <= 7 * 86400 or msg["current_pin"] != self.pin("leaf") or
                    msg["generation"] != (2 if self.ack else 1) or self.request not in (None, msg)):
                return mismatch
            self.request = msg
            self.requested = True
        elif not self.request:
            return fatal("unexpected_message")
        elif msg["renewal_id"] != self.request["renewal_id"]:
            return mismatch
        elif not self.promoted and self.now >= deadline(self.request["expires_at"]):
            return fatal("access_lost")
        elif kind == "renewal.csr":
            if not self.requested:
                return fatal("unexpected_message")
            if msg["csr"] != self.public["renewal_csr"]:
                return mismatch
            self.submitted = True
        elif kind == "renewal.issued":
            if not self.submitted:
                return fatal("unexpected_message")
            expected = "migrated" if self.request["generation"] == 2 else "replacement"
            if msg["leaf"] != self.public[expected]:
                return mismatch
            self.issued = expected
        elif not self.saved_leaf or msg["pin"] != self.pin(self.issued):
            return mismatch
        elif kind == "renewal.confirm":
            self.promoted = True
            return ["confirming"]
        elif kind == "renewal.confirmed":
            return ["hello"]
        return ["active"]

    def pin(self, name):
        return hashlib.sha256(unpad(self.public[name])).hexdigest()


def main():
    validators = schemas()
    directory = ROOT / "testdata/protocol/v1"
    files = [*sorted(directory.glob("*.json")), *sorted((ROOT / "schemas/protocol/v1").glob("*.schema.json"))]
    checksums = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(ROOT)}\n"
                        for p in files)
    if checksums != (directory / "SHA256SUMS").read_text(encoding="ascii"):
        raise ValueError("fixture or schema changed: review revision and checksums")
    manifest = decode((directory / "manifest.json").read_text(encoding="utf-8"))
    if manifest["revision"] != 4 or manifest["protocol"] != "tangguard.v1":
        raise ValueError("unknown fixture revision")
    public = decode((directory / "public.json").read_text(encoding="utf-8"))
    extra = decode((directory / "credentials.json").read_text(encoding="utf-8"))
    now = deadline(extra["now"])
    for name, vector in extra["transfers"].items():
        segments = [public.get(part, part) for part in vector["parts"]]
        body = vector["prefix"] + ".".join(segments)
        checksum = vector.get("checksum", hashlib.sha256(body.encode()).hexdigest())
        text = body + "." + checksum + vector.get("suffix", "")
        actual = transfer(text, vector.get("file", False), manifest["paired"], public, validators["pairing"], now)
        if actual != vector["expect"]:
            raise ValueError(f"{name}: got {actual}, want {vector['expect']}")
    used = set()
    covered = {"pairing"}
    inputs = manifest["inputs"]
    cases = manifest["transcripts"]
    for name, msg in extra["messages"].items():
        if name in inputs:
            raise ValueError(name)
        for field in ("anchor", "csr", "leaf"):
            if field in msg:
                msg[field] = public.get(msg[field], msg[field])
        inputs[name] = json.dumps(msg, separators=(",", ":"))
    if cases.keys() & extra["transcripts"].keys():
        raise ValueError("duplicate transcript")
    cases.update(extra["transcripts"])
    observation = decode((directory / "observation.json").read_text(encoding="utf-8"))
    if cases.keys() & observation["transcripts"].keys() or inputs.keys() & observation["messages"].keys():
        raise ValueError("duplicate observation vector")
    cases.update(observation["transcripts"])
    for key, msg in observation["messages"].items():
        inputs[key] = msg if isinstance(msg, str) else json.dumps(msg, separators=(",", ":"))
    for name, case in cases.items():
        credentials = Credentials(public, now)
        state = case.get("start", "hello")
        if state not in ("hello", "confirm", "active") or not case["steps"]:
            raise ValueError(name)
        offer = {"cache": [observation["messages"][key]["device"] for key in case.get("cache", [])]}
        for sender, key, *want in case["steps"]:
            if state == "closed":
                raise ValueError(f"{name}: step after close")
            if sender == "fixture":
                actual = credentials.event(state, key)
                if key.startswith("reconnect-"):
                    offer.clear()
            elif sender == "transport":
                actual = {"duplicate": [state, "duplicate", 409],
                          "binary": ["closed", "binary", 1003],
                          "deadline": fatal("timeout")}[key]
            elif sender in ("client", "server"):
                used.add(key)
                data = payload(inputs[key])
                actual = receive(sender, data, state, validators, manifest["paired"], offer, covered, credentials)
            else:
                raise ValueError(sender)
            if actual != want:
                raise ValueError(f"{name}: {state} {sender} {key}: got {actual}, want {want}")
            state = actual[0]
    if used != inputs.keys() or covered != validators.keys() - APPROVALS["SENDERS"].keys():
        raise ValueError("unused fixture or unexercised schema")
    count = APPROVALS["verify"](directory, validators, decode)
    OBSERVATION["fleet"](observation, validators, APPROVALS["instant"])
    OBSERVATION["checkpoints"](observation)
    print(f"v1 revision 4: {len(extra['transfers'])} transfers, {len(cases) + count} transcripts "
          f"({len(observation['transcripts'])} observation), fleet bounds passed")


if __name__ == "__main__":
    main()
