"""TACACS+ command authorization: session, service gate, command table and arguments."""

from __future__ import annotations

import hashlib
import json

ERROR = "invalid tacacs request"
STAGES = ("session", "service", "command", "policy", "verdict")
POLICIES = ("permissive", "strict")
DEFAULT_POLICY = "strict"
SERVICES = ("enable", "ppp", "shell")
GROUPS = ("core", "edge", "lab")
VENDORS = ("eos", "ios", "junos")
GROUP_VENDORS = {"core": ("ios", "junos"), "edge": ("eos", "ios"), "lab": ("eos", "junos")}
GROUP_LIMITS = {"core": 15, "edge": 5, "lab": 1}
COMMANDS = {
    "clear": (5, 4, ("all",)),
    "configure": (15, 0, ()),
    "copy": (15, 2, ("ftp:", "tftp:")),
    "reload": (15, 0, ()),
    "show": (1, 8, ()),
}
MAX_PRIV = 15
MAX_ARGS = 8
MAX_ARG = 32
SESSION_CHARS = "0123456789abcdef-"
NAME_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789._-"
COMMAND_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-"
ARG_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-_.:/="


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _session(value):
    text = _text(value, 32)
    if len(text) < 8:
        raise ValueError(ERROR)
    if any(char not in SESSION_CHARS for char in text):
        raise ValueError(ERROR)
    if not any(char.isdigit() for char in text):
        raise ValueError(ERROR)
    return text


def _name(value):
    text = _text(value, 24)
    if not text[0].isalpha() or not text[0].islower():
        raise ValueError(ERROR)
    if any(char not in NAME_CHARS for char in text):
        raise ValueError(ERROR)
    return text


def _command_name(value):
    text = _text(value, 32)
    if not text[0].isalpha() or not text[0].islower():
        raise ValueError(ERROR)
    if any(char not in COMMAND_CHARS for char in text):
        raise ValueError(ERROR)
    return text


def _argument(value):
    text = _text(value, MAX_ARG)
    if any(char not in ARG_CHARS for char in text):
        raise ValueError(ERROR)
    if text.startswith("-") or text.endswith("-"):
        raise ValueError(ERROR)
    return text


def _device(value):
    if not isinstance(value, dict) or set(value) != {"vendor", "group"}:
        raise ValueError(ERROR)
    vendor = _text(value["vendor"], 16)
    if vendor not in VENDORS:
        raise ValueError(ERROR)
    group = _text(value["group"], 16)
    if group not in GROUPS:
        raise ValueError(ERROR)
    if vendor not in GROUP_VENDORS[group]:
        raise ValueError(ERROR)
    return {"vendor": vendor, "group": group}


def _user(value):
    if not isinstance(value, dict) or set(value) != {"name", "priv"}:
        raise ValueError(ERROR)
    return {"name": _name(value["name"]), "priv": _count(value["priv"], 0, MAX_PRIV)}


def canonical_request(request):
    """Serialize a submitted request into comparable canonical bytes."""
    return json.dumps(
        request, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("ascii")


def digest_of(request):
    """Derive the lowercase hexadecimal digest of a submitted request."""
    return hashlib.sha256(canonical_request(request)).hexdigest()


def tacacs_profile(policy=DEFAULT_POLICY):
    """Report the command table, the group limits and the service vocabulary."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "services": list(SERVICES),
        "groups": list(GROUPS),
        "vendors": list(VENDORS),
        "group_limits": dict(GROUP_LIMITS),
        "commands": {
            name: {"min_priv": row[0], "arg_limit": row[1], "forbidden": list(row[2])}
            for name, row in COMMANDS.items()
        },
        "max_args": MAX_ARGS,
        "stages": list(STAGES),
    }


def parse_request(raw):
    """Check the envelope, the session identifier and the device pairing."""
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    if set(raw) != {"session", "user", "service", "command", "device"}:
        raise ValueError(ERROR)
    service = _text(raw["service"], 16)
    if service not in SERVICES:
        raise ValueError(ERROR)
    return {
        "state": "session",
        "stage": "session",
        "stages": list(STAGES[:1]),
        "source": raw,
        "session": _session(raw["session"]),
        "device": _device(raw["device"]),
        "service": service,
        "user": {"name": "", "priv": -1},
        "command": {"name": "", "args": []},
        "grant": {},
        "decision": "",
        "policy": DEFAULT_POLICY,
    }


def check_user(state):
    """Check the user shape, the group privilege ceiling and the service gate."""
    if state.get("state") != "session":
        return state
    user = _user(state["source"]["user"])
    ceiling = GROUP_LIMITS[state["device"]["group"]]
    if user["priv"] > ceiling:
        raise ValueError(ERROR)
    service = state["service"]
    if service == "enable" and user["priv"] != MAX_PRIV:
        raise ValueError(ERROR)
    if service == "shell" and user["priv"] < 1:
        raise ValueError(ERROR)
    if service == "ppp" and not user["name"].startswith("svc-"):
        raise ValueError(ERROR)
    out = dict(state)
    out["user"] = user
    out["state"] = "service"
    out["stage"] = "service"
    out["stages"] = list(STAGES[:2])
    return out


def check_command(state, policy=DEFAULT_POLICY):
    """Check the command shape, the table entry and the privilege threshold."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "service":
        return state
    raw = state["source"]["command"]
    if not isinstance(raw, dict) or set(raw) != {"name", "args"}:
        raise ValueError(ERROR)
    if not isinstance(raw["args"], list) or len(raw["args"]) > MAX_ARGS:
        raise ValueError(ERROR)
    name = _command_name(raw["name"])
    priv = state["user"]["priv"]
    if name not in COMMANDS:
        if policy == "permissive" and priv == MAX_PRIV:
            out = dict(state)
            out["command"] = {"name": name, "args": []}
            out["grant"] = {"min_priv": 0, "arg_limit": MAX_ARGS, "forbidden": []}
            out["state"] = "command"
            out["stage"] = "command"
            out["stages"] = list(STAGES[:3])
            return out
        raise ValueError(ERROR)
    min_priv, arg_limit, forbidden = COMMANDS[name]
    if priv < min_priv:
        raise ValueError(ERROR)
    out = dict(state)
    out["command"] = {"name": name, "args": []}
    out["grant"] = {"min_priv": min_priv, "arg_limit": arg_limit, "forbidden": list(forbidden)}
    out["state"] = "command"
    out["stage"] = "command"
    out["stages"] = list(STAGES[:3])
    return out


def check_arguments(state):
    """Check the argument count, the character set and the forbidden tokens."""
    if state.get("state") != "command":
        return state
    grant = state["grant"]
    raw = state["source"]["command"]["args"]
    if len(raw) > grant["arg_limit"]:
        raise ValueError(ERROR)
    args = []
    for item in raw:
        arg = _argument(item)
        if arg in grant["forbidden"]:
            raise ValueError(ERROR)
        args.append(arg)
    out = dict(state)
    out["command"] = {"name": state["command"]["name"], "args": args}
    out["state"] = "checked"
    out["stage"] = "policy"
    out["stages"] = list(STAGES[:4])
    return out


def _reject(stage, reason):
    cutoff = STAGES.index(stage) + 1
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[:cutoff]),
        "command": "",
        "args": [],
        "priv": -1,
        "decision": "",
        "digest": "",
    }


def run_tacacs(raw, policy=DEFAULT_POLICY):
    """Walk session, service, command, policy and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(raw, dict):
        return _reject("session", "malformed_request")
    try:
        parsed = parse_request(raw)
    except ValueError:
        return _reject("session", "malformed_request")
    try:
        served = check_user(parsed)
    except ValueError:
        return _reject("service", "service_refused")
    try:
        chosen = check_command(served, policy)
    except ValueError:
        return _reject("command", "command_refused")
    try:
        checked = check_arguments(chosen)
    except ValueError:
        return _reject("policy", "arguments_refused")
    return {
        "state": "published",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "command": checked["command"]["name"],
        "args": list(checked["command"]["args"]),
        "priv": checked["user"]["priv"],
        "group": checked["device"]["group"],
        "service": checked["service"],
        "policy": policy,
        "decision": "permit",
        "digest": digest_of(raw),
    }