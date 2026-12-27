"""Replay TG-008 foundation fixtures locally, without network schema resolution."""

import hashlib
import json
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource


ROOT = Path(__file__).resolve().parents[1]
BASE = "https://tangguard.invalid/protocol/v1/"
SENDER = {"hello": "client", "welcome": "server", "devices.synced": "server", "ready": "client"}
CLOSE = {
    "invalid_message": 1008, "unsupported_version": 1002, "unexpected_message": 1002,
    "timeout": 1008, "access_lost": 1008, "overloaded": 1013, "internal_error": 1011,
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
    if set(docs) != set(SENDER) | {"common", "error"}:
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


def receive(sender, data, state, validators, paired, offer, covered):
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
    if not isinstance(kind, str) or kind not in validators:
        return fatal("invalid_message")
    if kind in ("hello", "welcome") and type(msg.get("version")) is int and msg["version"] != 1:
        return fatal("unsupported_version")
    if not validators[kind].is_valid(msg):
        return fatal("invalid_message")
    if kind == "error":
        covered.add(kind)
        return fatal(msg["code"])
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
        covered.add(kind)
        if msg.get("inventory_etag") != offer.get("inventory_etag") and "observe" in msg["capabilities"]:
            return ["inventory"]
        return ["ready"]
    covered.add(kind)
    return ["active" if kind == "ready" else "ready"]


def main():
    validators = schemas()
    directory = ROOT / "testdata/protocol/v1"
    files = [directory / "manifest.json", *sorted((ROOT / "schemas/protocol/v1").glob("*.schema.json"))]
    checksums = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(ROOT)}\n"
                        for p in files)
    if checksums != (directory / "SHA256SUMS").read_text(encoding="ascii"):
        raise ValueError("fixture or schema changed: review revision and checksums")
    manifest = decode(files[0].read_text(encoding="utf-8"))
    if manifest["revision"] != 1 or manifest["protocol"] != "tangguard.v1":
        raise ValueError("unknown fixture revision")
    used = set()
    covered = set()
    inputs = manifest["inputs"]
    cases = manifest["transcripts"]
    for name, case in cases.items():
        state = case.get("start", "hello")
        if state not in ("hello", "confirm") or not case["steps"]:
            raise ValueError(name)
        offer = {}
        for sender, key, *want in case["steps"]:
            if state == "closed":
                raise ValueError(f"{name}: step after close")
            if sender == "transport":
                actual = {"duplicate": [state, "duplicate", 409],
                          "binary": ["closed", "binary", 1003],
                          "deadline": fatal("timeout")}[key]
            elif sender in ("client", "server"):
                used.add(key)
                data = payload(inputs[key])
                actual = receive(sender, data, state, validators, manifest["paired"], offer, covered)
            else:
                raise ValueError(sender)
            if actual != want:
                raise ValueError(f"{name}: {state} {sender} {key}: got {actual}, want {want}")
            state = actual[0]
    if used != inputs.keys() or covered != validators.keys():
        raise ValueError("unused fixture or unexercised schema")
    print(f"v1 revision 1: {len(inputs)} inputs, {len(cases)} transcripts passed")


if __name__ == "__main__":
    main()
