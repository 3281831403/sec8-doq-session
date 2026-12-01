"""DNS over QUIC stream sessions: framing, admission and accounting.

A DoQ server reads a length prefixed stream of queries from one QUIC stream,
checks the session against the listening policy (ALPN, idle timeout, early
data), assigns client initiated bidirectional stream identifiers, resolves each
query and finally commits the session exactly once. Refused sessions must not
consume a stream identifier or a session slot.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping

MAX_FRAMES = 16
STREAM_STEP = 4


def _fail(reason):
    return {"ok": False, "reason": reason, "replies": [], "digest": None, "cached": False}


def _hex_bytes(text):
    if not isinstance(text, str) or len(text) % 2:
        raise ValueError("hex text must have an even length")
    if any(char not in "0123456789abcdefABCDEF" for char in text):
        raise ValueError("hex text must be hexadecimal")
    return bytes.fromhex(text)


def _read_payload(payload):
    if not payload:
        raise ValueError("frame payload is empty")
    try:
        text = payload.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("frame payload must be ascii") from exc
    parts = text.split("|")
    if len(parts) != 3:
        raise ValueError("frame payload carries three fields")
    try:
        msg_id = int(parts[0], 10)
        qtype = int(parts[2], 10)
    except ValueError as exc:
        raise ValueError("frame identifiers must be decimal") from exc
    if not 0 <= msg_id <= 0xFFFF or not 0 <= qtype <= 0xFFFF:
        raise ValueError("frame identifiers are out of range")
    qname = parts[1]
    if not qname or len(qname) > 63 or "." in qname:
        raise ValueError("frame question name must be a single label")
    return {"id": msg_id, "qname": qname, "qtype": qtype}


def decode_stream(text):
    """Decode a length prefixed HEX stream into query frames."""
    raw = _hex_bytes(text)
    frames = []
    pos = 0
    while pos < len(raw):
        if pos + 2 > len(raw):
            break
        size = int.from_bytes(raw[pos:pos + 2], "little")
        pos += 2
        if size == 0:
            raise ValueError("frame must carry a payload")
        if pos + size > len(raw):
            raise ValueError("frame is truncated")
        frames.append(_read_payload(raw[pos:pos + size]))
        pos += size
    if not frames:
        raise ValueError("stream must carry at least one frame")
    if len(frames) > MAX_FRAMES:
        raise ValueError("too many frames in one stream")
    return frames


def encode_stream(frames):
    """Encode query frames back into the length prefixed HEX stream."""
    if not isinstance(frames, (list, tuple)) or not frames:
        raise ValueError("frames must be a non-empty sequence")
    if len(frames) > MAX_FRAMES:
        raise ValueError("too many frames in one stream")
    out = bytearray()
    for frame in frames:
        if not isinstance(frame, Mapping):
            raise ValueError("frame must be a mapping")
        payload = "%d|%s|%d" % (frame.get("id"), frame.get("qname"), frame.get("qtype"))
        try:
            raw = payload.encode("ascii")
        except (AttributeError, UnicodeEncodeError) as exc:
            raise ValueError("frame payload must be ascii") from exc
        if not 1 <= len(raw) <= 0xFFFF:
            raise ValueError("frame payload is out of range")
        out += (len(raw) + 2).to_bytes(2, "big")
        out += raw
    return bytes(out).hex()


def check_session(session, policy):
    """Check ALPN, idle timeout and early data for one session."""
    if not isinstance(session, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("session and policy must be mappings")
    alpns = policy.get("alpns", ("doq",))
    if not isinstance(alpns, (list, tuple)):
        raise ValueError("policy alpns must be a sequence")
    if str(session.get("alpn", "")).lower() not in [item.lower() for item in alpns]:
        return {"ok": False, "reason": "alpn"}
    limit = policy.get("max_idle_ms", 30000)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("max_idle_ms must be a positive integer")
    if session.get("idle_ms", 0) >= limit:
        return {"ok": False, "reason": "idle"}
    if session.get("early", False):
        if not policy.get("allow_early", False):
            return {"ok": False, "reason": "early"}
        early_types = policy.get("early_types", (1, 28))
        for frame in session.get("frames", ()):
            if frame.get("qtype") in early_types:
                return {"ok": False, "reason": "early_type"}
    return {"ok": True, "reason": None}


def plan_streams(session, policy):
    """Assign client initiated stream identifiers to the query frames."""
    if not isinstance(session, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("session and policy must be mappings")
    frames = session.get("frames", ())
    if not isinstance(frames, (list, tuple)) or not frames:
        raise ValueError("session must carry frames")
    limit = policy.get("max_streams", 8)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("max_streams must be a positive integer")
    if len(frames) >= limit:
        return {"ok": False, "reason": "streams", "ids": []}
    ids = [index for index in range(len(frames))]
    return {"ok": True, "reason": None, "ids": ids}


def digest_session(record):
    """Fold one admitted session into a stable transcript digest."""
    if not isinstance(record, Mapping):
        raise ValueError("record must be a mapping")
    text = "|".join(
        (
            str(record.get("sid")),
            str(record.get("alpn")),
            ",".join(str(item["stream"]) for item in record.get("replies", [])),
            ",".join(str(item["answer"]) for item in record.get("replies", [])),
        )
    )
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:40]


def admit(request, policy, state):
    """Run the session pipeline: decode, check, plan, resolve, commit."""
    if not isinstance(request, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("request and policy must be mappings")
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    answers = state.get("answers", {})
    replies = state.setdefault("replies", {})
    stats = state.setdefault("stats", {"sessions": 0, "refused": 0, "frames": 0})
    if not isinstance(answers, Mapping) or not isinstance(replies, dict):
        raise ValueError("session tables are malformed")
    if not isinstance(stats, dict):
        raise ValueError("session counters are malformed")
    try:
        frames = decode_stream(request.get("hex"))
    except ValueError:
        stats["refused"] += 1
        return _fail("wire")
    session = {
        "sid": request.get("sid"),
        "alpn": request.get("alpn"),
        "idle_ms": request.get("idle_ms", 0),
        "early": bool(request.get("early", False)),
        "frames": frames,
    }
    if not isinstance(session["sid"], str) or not session["sid"]:
        stats["refused"] += 1
        return _fail("session")
    key = "%s" % (request.get("hex"),)
    if key in replies:
        result = dict(replies[key])
        result["cached"] = True
        return result
    verdict = check_session(session, policy)
    if not verdict["ok"]:
        stats["refused"] += 1
        return _fail(verdict["reason"])
    plan = plan_streams(session, policy)
    if not plan["ok"]:
        stats["sessions"] += 1
        return _fail(plan["reason"])
    record = {"sid": session["sid"], "alpn": session["alpn"], "replies": []}
    for stream_id, frame in zip(plan["ids"], frames):
        if frame["qname"] not in answers:
            stats["refused"] += 1
            return _fail("noanswer")
        record["replies"].append(
            {"stream": stream_id, "id": frame["id"], "answer": answers[frame["qname"]]}
        )
    digest = digest_session(record)
    record["digest"] = digest
    stats["sessions"] += 1
    stats["frames"] += len(record["replies"])
    replies[key] = dict(record)
    return {
        "ok": True,
        "reason": None,
        "replies": record["replies"],
        "digest": digest,
        "cached": False,
    }