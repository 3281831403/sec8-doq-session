"""Specification coverage tests for DoQ session handling."""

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


# --- framing ----------------------------------------------------------------

def test_length_prefix_is_two_byte_big_endian():
    wire = encode_stream([frame(1, "abc", 1)])
    payload = b"1|abc|1"
    assert wire == (len(payload).to_bytes(2, "big") + payload).hex()


def test_big_endian_multibyte_length_round_trips():
    qname = "a" * 63
    frames = [frame(1, qname, 1)]
    wire = encode_stream(frames)
    assert decode_stream(wire) == frames
    # A two-byte length must not be read little endian.
    raw = bytes.fromhex(wire)
    assert int.from_bytes(raw[:2], "big") == len(raw) - 2


def test_zero_length_frame_is_corruption():
    with pytest.raises(ValueError):
        decode_stream("0000")


def test_truncated_payload_is_corruption():
    payload = b"1|abc|1"
    wire = (len(payload).to_bytes(2, "big") + payload[:-1]).hex()
    with pytest.raises(ValueError):
        decode_stream(wire)


def test_half_length_prefix_at_tail_is_corruption():
    wire = encode_stream([frame(1, "abc", 1)])
    with pytest.raises(ValueError):
        decode_stream(wire + "00")


def test_empty_stream_is_corruption():
    with pytest.raises(ValueError):
        decode_stream("")


def test_odd_hex_text_is_corruption():
    with pytest.raises(ValueError):
        decode_stream("abc")


def test_more_than_sixteen_frames_is_corruption():
    wire = encode_stream([frame(i, "abc", 1) for i in range(16)])
    assert len(decode_stream(wire)) == 16
    wire17 = encode_stream([frame(i, "abc", 1) for i in range(16)])
    raw = bytes.fromhex(wire17) + bytes.fromhex(encode_stream([frame(16, "abc", 1)]))
    with pytest.raises(ValueError):
        decode_stream(raw.hex())


@pytest.mark.parametrize("qname", ["", "a" * 64, "a.b", ".ab", "ab."])
def test_question_name_must_be_single_label_1_to_63(qname):
    payload = ("1|%s|1" % qname).encode("ascii")
    wire = (len(payload).to_bytes(2, "big") + payload).hex()
    with pytest.raises(ValueError):
        decode_stream(wire)


def test_payload_must_have_three_fields():
    payload = b"1|abc"
    wire = (len(payload).to_bytes(2, "big") + payload).hex()
    with pytest.raises(ValueError):
        decode_stream(wire)


def test_identifiers_must_be_decimal_in_range():
    for bad in ("65536|abc|1", "1|abc|99999", "x|abc|1", "1|abc|x"):
        payload = bad.encode("ascii")
        wire = (len(payload).to_bytes(2, "big") + payload).hex()
        with pytest.raises(ValueError):
            decode_stream(wire)


# --- session checks ----------------------------------------------------------

def test_alpn_is_case_sensitive_and_verbatim():
    session = {"alpn": "DOQ", "idle_ms": 10, "frames": [frame(1, "abc", 1)]}
    assert check_session(session, policy())["reason"] == "alpn"
    session["alpn"] = "DoQ"
    assert check_session(session, policy())["reason"] == "alpn"
    session["alpn"] = "doq"
    assert check_session(session, policy())["ok"] is True


def test_idle_equal_to_limit_is_allowed():
    session = {"alpn": "doq", "idle_ms": 30000, "frames": [frame(1, "abc", 1)]}
    assert check_session(session, policy())["ok"] is True
    session["idle_ms"] = 30001
    assert check_session(session, policy())["reason"] == "idle"


def test_early_data_denied_by_policy_rejects_whole_session():
    session = {
        "alpn": "doq",
        "idle_ms": 10,
        "early": True,
        "frames": [frame(1, "abc", 1)],
    }
    assert check_session(session, policy(allow_early=False))["reason"] == "early"


def test_early_data_only_allows_idempotent_types():
    good = {"alpn": "doq", "early": True, "frames": [frame(1, "abc", 1), frame(2, "d", 28)]}
    assert check_session(good, policy())["ok"] is True
    bad = {"alpn": "doq", "early": True, "frames": [frame(1, "abc", 1), frame(2, "d", 15)]}
    assert check_session(bad, policy())["reason"] == "early_type"


def test_non_early_session_is_not_type_restricted():
    session = {"alpn": "doq", "early": False, "frames": [frame(1, "abc", 15)]}
    assert check_session(session, policy())["ok"] is True


# --- stream planning ---------------------------------------------------------

def test_plan_uses_step_four_from_zero():
    frames = [frame(i, "abc", 1) for i in range(4)]
    assert plan_streams({"frames": frames}, policy())["ids"] == [0, 4, 8, 12]


def test_plan_equal_to_concurrency_limit_is_allowed():
    frames = [frame(i, "abc", 1) for i in range(4)]
    plan = plan_streams({"frames": frames}, policy())
    assert plan["ok"] is True
    over = plan_streams({"frames": frames + [frame(4, "abc", 1)]}, policy())
    assert over["ok"] is False
    assert over["reason"] == "streams"
    assert over["ids"] == []


# --- digest ------------------------------------------------------------------

def test_digest_follows_ordered_verbatim_concatenation():
    record = {
        "sid": "s1",
        "alpn": "doq",
        "replies": [{"stream": 0, "id": 1, "answer": "192.0.2.1"}],
    }
    assert digest_session(record) == "bb9e3fffffd102786e3611aa2db0fc67390e9cd6"
    multi = {
        "sid": "s2",
        "alpn": "doq",
        "replies": [
            {"stream": 0, "id": 1, "answer": "192.0.2.1"},
            {"stream": 4, "id": 2, "answer": "192.0.2.2"},
        ],
    }
    assert digest_session(multi) == "40fd272463dedecd52cade2cfae54709b93599b1"
    assert len(digest_session(record)) == 40


# --- admit pipeline ----------------------------------------------------------

def _state():
    return {"answers": {"abc": "192.0.2.1", "def": "192.0.2.2"}}


def test_admit_happy_path_counts_and_caches():
    state = _state()
    wire = encode_stream([frame(1, "abc", 1)])
    result = admit({"sid": "s1", "alpn": "doq", "hex": wire, "idle_ms": 5}, policy(), state)
    assert result["ok"] is True
    assert result["cached"] is False
    assert result["replies"] == [{"stream": 0, "id": 1, "answer": "192.0.2.1"}]
    assert state["stats"] == {"sessions": 1, "refused": 0, "frames": 1}


def test_wire_failure_only_increments_refused():
    state = _state()
    result = admit({"sid": "s1", "alpn": "doq", "hex": "0000"}, policy(), state)
    assert result["ok"] is False
    assert result["reason"] == "wire"
    assert state["stats"] == {"sessions": 0, "refused": 1, "frames": 0}
    assert state["replies"] == {}


def test_session_policy_failure_only_increments_refused():
    state = _state()
    wire = encode_stream([frame(1, "abc", 1)])
    result = admit({"sid": "s1", "alpn": "DOQ", "hex": wire}, policy(), state)
    assert result["reason"] == "alpn"
    assert state["stats"] == {"sessions": 0, "refused": 1, "frames": 0}


def test_plan_failure_does_not_consume_session_or_frames():
    state = _state()
    wire = encode_stream([frame(i, "abc", 1) for i in range(5)])
    result = admit({"sid": "s1", "alpn": "doq", "hex": wire}, policy(), state)
    assert result["ok"] is False
    assert result["reason"] == "streams"
    assert state["stats"] == {"sessions": 0, "refused": 1, "frames": 0}
    assert state["replies"] == {}


def test_missing_answer_rejects_whole_session_without_partial_reply():
    state = _state()
    wire = encode_stream([frame(1, "abc", 1), frame(2, "ghost", 1)])
    result = admit({"sid": "s1", "alpn": "doq", "hex": wire}, policy(), state)
    assert result["ok"] is False
    assert result["reason"] == "noanswer"
    assert result["replies"] == []
    assert state["stats"] == {"sessions": 0, "refused": 1, "frames": 0}
    assert state["replies"] == {}


def test_replay_same_session_returns_cached_and_marks_it():
    state = _state()
    wire = encode_stream([frame(1, "abc", 1)])
    request = {"sid": "s1", "alpn": "doq", "hex": wire, "idle_ms": 5}
    first = admit(request, policy(), state)
    second = admit(dict(request), policy(), state)
    assert first["cached"] is False
    assert second["cached"] is True
    assert second["digest"] == first["digest"]
    assert second["replies"] == first["replies"]
    assert state["stats"] == {"sessions": 1, "refused": 0, "frames": 1}


def test_different_sessions_with_identical_stream_are_separate_orders():
    state = _state()
    wire = encode_stream([frame(1, "abc", 1)])
    r1 = admit({"sid": "s1", "alpn": "doq", "hex": wire}, policy(), state)
    r2 = admit({"sid": "s2", "alpn": "doq", "hex": wire}, policy(), state)
    assert r1["cached"] is False
    assert r2["cached"] is False
    assert r1["digest"] != r2["digest"]
    assert state["stats"] == {"sessions": 2, "refused": 0, "frames": 2}


def test_replay_with_policy_violation_is_still_refused():
    state = _state()
    wire = encode_stream([frame(1, "abc", 1)])
    ok = admit({"sid": "s1", "alpn": "doq", "hex": wire}, policy(), state)
    assert ok["ok"] is True
    bad = admit({"sid": "s1", "alpn": "nope", "hex": wire}, policy(), state)
    assert bad["ok"] is False
    assert bad["cached"] is False
    assert state["stats"] == {"sessions": 1, "refused": 1, "frames": 1}


def test_multi_frame_commit_assigns_step_four_stream_ids():
    state = _state()
    wire = encode_stream([frame(1, "abc", 1), frame(2, "def", 28)])
    result = admit({"sid": "s9", "alpn": "doq", "hex": wire}, policy(), state)
    assert result["ok"] is True
    assert [r["stream"] for r in result["replies"]] == [0, 4]
    assert state["stats"] == {"sessions": 1, "refused": 0, "frames": 2}
    assert result["digest"] == digest_session(
        {"sid": "s9", "alpn": "doq", "replies": result["replies"]}
    )
