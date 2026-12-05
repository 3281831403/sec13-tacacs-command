"""Public smoke tests for the TACACS+ command authorization chain."""

from __future__ import annotations

import hashlib

import pytest

from tacacscmd import (
    STAGES,
    canonical_request,
    check_arguments,
    check_command,
    check_user,
    digest_of,
    parse_request,
    run_tacacs,
    tacacs_profile,
)

CORE = {"vendor": "ios", "group": "core"}
EDGE = {"vendor": "ios", "group": "edge"}
LAB = {"vendor": "eos", "group": "lab"}


def request(session="0a1b2c3d", user=None, service="shell", command=None, device=None):
    return {
        "session": session,
        "user": {"name": "netops", "priv": 5} if user is None else dict(user),
        "service": service,
        "command": {"name": "show", "args": ["version"]} if command is None else dict(command),
        "device": dict(EDGE if device is None else device),
    }


def served(raw):
    return check_user(parse_request(raw))


def chosen(raw, policy="strict"):
    return check_command(served(raw), policy)


def checked(raw, policy="strict"):
    return check_arguments(chosen(raw, policy))


def test_profile_tables_and_canonical_digest():
    front = tacacs_profile()
    assert front["group_limits"] == {"core": 15, "edge": 5, "lab": 1}
    assert front["commands"]["clear"] == {"min_priv": 5, "arg_limit": 4, "forbidden": ["all"]}
    assert front["commands"]["configure"] == {"min_priv": 15, "arg_limit": 0, "forbidden": []}
    assert front["commands"]["copy"] == {"min_priv": 15, "arg_limit": 2, "forbidden": ["ftp:", "tftp:"]}
    assert front["max_args"] == 8 and front["stages"] == list(STAGES)
    assert front["services"] == ["enable", "ppp", "shell"]
    with pytest.raises(ValueError):
        tacacs_profile("loose")

    assert canonical_request({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    raw = request()
    assert digest_of(raw) == hashlib.sha256(canonical_request(raw)).hexdigest()
    parsed = parse_request(raw)
    assert parsed["state"] == "session" and parsed["stages"] == ["session"]
    assert parsed["session"] == "0a1b2c3d"
    assert parsed["device"] == {"vendor": "ios", "group": "edge"}
    assert parsed["service"] == "shell"


def test_session_and_device_pairing():
    for bad in ("s3ss", "0A1B2C3D", "abcdefab", "0" * 40, "0a1b 2c3d", "0a1b_2c3d"):
        with pytest.raises(ValueError):
            parse_request(request(session=bad))
    with pytest.raises(ValueError):
        parse_request(request(device={"vendor": "eos", "group": "core"}))
    with pytest.raises(ValueError):
        parse_request(request(device={"vendor": "junos", "group": "edge"}))
    with pytest.raises(ValueError):
        parse_request(request(device={"vendor": "ios"}))
    with pytest.raises(ValueError):
        parse_request(request(service="exec"))
    with pytest.raises(ValueError):
        parse_request(dict(request(), extra=1))

    assert parse_request(request(device=CORE))["device"]["group"] == "core"
    assert parse_request(request(session="deadbeef01"))["session"] == "deadbeef01"


def test_group_ceiling_and_service_gate():
    with pytest.raises(ValueError):
        served(request(user={"name": "netops", "priv": 6}))
    with pytest.raises(ValueError):
        served(request(user={"name": "netops", "priv": 2}, device=LAB))
    with pytest.raises(ValueError):
        served(request(user={"name": "netops", "priv": 0}))
    with pytest.raises(ValueError):
        served(request(user={"name": "netops", "priv": 14}, service="enable", device=CORE))
    with pytest.raises(ValueError):
        served(request(user={"name": "netops", "priv": 15}, service="enable", device=EDGE))
    with pytest.raises(ValueError):
        served(request(service="ppp"))
    with pytest.raises(ValueError):
        served(request(user={"name": "Netops", "priv": 5}))

    assert served(request(user={"name": "netops", "priv": 5}))["stages"] == list(STAGES[:2])
    boss = served(request(user={"name": "netops", "priv": 15}, service="enable", device=CORE))
    assert boss["user"]["priv"] == 15 and boss["service"] == "enable"
    olt = served(request(user={"name": "svc-olt1", "priv": 0}, service="ppp", device=LAB))
    assert olt["service"] == "ppp" and olt["user"]["priv"] == 0


def test_command_table_and_privilege_threshold():
    unknown = {"name": "wipe", "args": []}
    boss = request(user={"name": "netops", "priv": 15}, command=unknown, device=CORE)
    with pytest.raises(ValueError):
        chosen(boss)
    assert chosen(boss, "permissive")["grant"] == {"min_priv": 0, "arg_limit": 8, "forbidden": []}
    with pytest.raises(ValueError):
        chosen(request(user={"name": "netops", "priv": 14}, command=unknown, device=CORE), "permissive")

    with pytest.raises(ValueError):
        chosen(request(user={"name": "netops", "priv": 10}, command={"name": "reload", "args": []}, device=CORE))
    with pytest.raises(ValueError):
        chosen(request(user={"name": "netops", "priv": 4}, command={"name": "clear", "args": ["counters"]}))
    with pytest.raises(ValueError):
        chosen(request(command={"name": "Show", "args": []}))

    shown = chosen(request())
    assert shown["grant"] == {"min_priv": 1, "arg_limit": 8, "forbidden": []}
    assert shown["command"] == {"name": "show", "args": []}
    assert shown["stages"] == list(STAGES[:3])
    clear = chosen(request(user={"name": "netops", "priv": 5}, command={"name": "clear", "args": ["counters"]}))
    assert clear["grant"]["min_priv"] == 5


def test_arguments_and_staged_rollback():
    five = request(
        command={"name": "clear", "args": ["counters", "interface", "gi1", "detail", "verbose"]},
        user={"name": "netops", "priv": 5},
    )
    with pytest.raises(ValueError):
        checked(five)
    banned = request(command={"name": "clear", "args": ["all"]}, user={"name": "netops", "priv": 5})
    with pytest.raises(ValueError):
        checked(banned)
    with pytest.raises(ValueError):
        checked(
            request(
                command={"name": "configure", "args": ["terminal"]},
                user={"name": "netops", "priv": 15},
                device=CORE,
            )
        )
    with pytest.raises(ValueError):
        checked(request(command={"name": "show", "args": ["ver?ion"]}))
    with pytest.raises(ValueError):
        checked(request(command={"name": "show", "args": ["-flag"]}))

    ok = checked(request(command={"name": "show", "args": ["version", "uptime"]}))
    assert ok["command"] == {"name": "show", "args": ["version", "uptime"]}
    assert ok["stages"] == list(STAGES[:4])
    four = checked(
        request(
            command={"name": "clear", "args": ["counters", "interface", "gi1", "detail"]},
            user={"name": "netops", "priv": 5},
        )
    )
    assert len(four["command"]["args"]) == 4

    out = run_tacacs(banned)
    assert out["state"] == "rejected" and out["stage"] == "policy"
    assert out["stages"] == list(STAGES[:4])
    assert out["command"] == "" and out["args"] == [] and out["priv"] == -1
    assert out["decision"] == "" and out["digest"] == ""
    assert run_tacacs(request())["decision"] == "permit"


    from_out = run_tacacs(request())
    assert from_out["state"] == "published" and from_out["stages"] == list(STAGES)
    assert from_out["command"] == "show" and from_out["args"] == ["version"]
    assert from_out["priv"] == 5 and from_out["group"] == "edge"
    assert from_out["digest"] == digest_of(request())
    with pytest.raises(ValueError):
        run_tacacs(request(), "loose")

    refused = run_tacacs(request(user={"name": "netops", "priv": 6}))
    assert refused["stage"] == "service" and refused["stages"] == list(STAGES[:2])
    refused = run_tacacs(request(command={"name": "wipe", "args": []}))
    assert refused["stage"] == "command" and refused["stages"] == list(STAGES[:3])