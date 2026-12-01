"""Public smoke tests for DoQ session handling."""

from __future__ import annotations

import pytest

from doqses import (
    admit,
    check_session,
    decode_stream,
    digest_session,
    encode_stream,
    plan_streams,
)


def frame(msg_id, qname, qtype):
    return {"id": msg_id, "qname": qname, "qtype": qtype}


def policy(**overrides):
    value = {
        "alpns": ["doq"],
        "max_idle_ms": 30000,
        "allow_early": True,
        "early_types": [1, 28],
        "max_streams": 4,
    }
    value.update(overrides)
    return value


def test_frames_round_trip_through_the_wire():
    frames = [frame(1, "example", 1), frame(2, "other", 28)]
    wire = encode_stream(frames)
    assert decode_stream(wire) == frames


def test_stream_framing_edges_are_refused():
    wire = encode_stream([frame(1, "example", 1)])
    assert decode_stream(wire) == [frame(1, "example", 1)]
    with pytest.raises(ValueError):
        decode_stream(wire + "00")
    with pytest.raises(ValueError):
        decode_stream("0000")
    with pytest.raises(ValueError):
        decode_stream("")


def test_alpn_must_match_exactly():
    session = {"alpn": "DOQ", "idle_ms": 10, "frames": [frame(1, "example", 1)]}
    assert check_session(session, policy())["reason"] == "alpn"
    session["alpn"] = "doq"
    assert check_session(session, policy())["ok"] is True


def test_stream_plan_assigns_step_four_identifiers():
    frames = [frame(index, "example", 1) for index in range(4)]
    plan = plan_streams({"frames": frames}, policy())
    assert plan["ids"] == [0, 4, 8, 12]
    assert plan_streams({"frames": frames + [frame(4, "example", 1)]}, policy())["reason"] == "streams"


def test_admit_commits_a_session_once():
    state = {"answers": {"example": "192.0.2.1"}}
    wire = encode_stream([frame(1, "example", 1)])
    result = admit({"sid": "s1", "alpn": "doq", "hex": wire, "idle_ms": 5}, policy(), state)
    assert result["ok"] is True
    assert result["replies"] == [{"stream": 0, "id": 1, "answer": "192.0.2.1"}]
    assert result["digest"] == digest_session(
        {"sid": "s1", "alpn": "doq", "replies": result["replies"]}
    )
    assert state["stats"] == {"sessions": 1, "refused": 0, "frames": 1}