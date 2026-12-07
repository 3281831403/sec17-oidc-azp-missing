"""ID token validation for a relying party that already holds a login nonce.

Ordered stages: relying-party parse, protected header, claim set, temporal
window, nonce freshness, session finish.  Each stage is a pure function of the
previous state and refuses without mutating anything it was given.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid id token"
STAGES = ("parse", "header", "claims", "temporal", "nonce", "finish")
ALGS = ("RS256", "ES256", "PS256")
AMR = ("pwd", "mfa", "hwk", "swk")
MAX_ISS = 2
MAX_AUD = 3
MAX_ALGS = 3
MAX_AMR = 3
MAX_SKEW = 120
MAX_AGE_LOW = 60
MAX_AGE_HIGH = 3600
CLIENT = re.compile(r"^[a-z][a-z0-9._-]{5,31}$")
ISSUER = re.compile(r"^https://[a-z0-9][a-z0-9.-]*[a-z0-9]$")
KID = re.compile(r"^[A-Za-z0-9._-]{4,40}$")
SUB = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{2,63}$")
NONCE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _object(value, required, optional=()):
    if not isinstance(value, dict):
        _fail()
    if not set(required) <= set(value) <= set(required) | set(optional):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def profile():
    """Report the vocabulary and numeric windows used by the verifier."""
    return {
        "stages": list(STAGES),
        "algs": list(ALGS),
        "amr": list(AMR),
        "issuers": [1, MAX_ISS],
        "audiences": [1, MAX_AUD],
        "skew": [0, MAX_SKEW],
        "max_age": [MAX_AGE_LOW, MAX_AGE_HIGH],
    }


def compile_rp(document):
    """Validate the relying-party registration document."""
    if not isinstance(document, dict) or set(document) != {"rp"}:
        _fail()
    raw = _exact(
        document["rp"],
        ("client_id", "issuers", "algs", "skew", "max_age", "require_nonce"),
    )
    client = raw["client_id"]
    if not isinstance(client, str) or CLIENT.match(client) is None:
        _fail()
    issuers = []
    for item in _items(raw["issuers"], 1, MAX_ISS):
        text = _text(item, 64)
        if ISSUER.match(text) is None or text in issuers:
            _fail()
        issuers.append(text)
    algs = []
    for item in _items(raw["algs"], 1, MAX_ALGS):
        if item not in ALGS or item in algs:
            _fail()
        algs.append(item)
    skew = _int(raw["skew"], 0, MAX_SKEW)
    age = _int(raw["max_age"], MAX_AGE_LOW, MAX_AGE_HIGH)
    if not isinstance(raw["require_nonce"], bool):
        _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "client_id": client,
        "issuers": issuers,
        "algs": algs,
        "skew": skew,
        "max_age": age,
        "require_nonce": raw["require_nonce"],
    }


def read_header(parsed, token):
    """Admit only the registered algorithm, the JWT type and a sane key id."""
    if parsed.get("state") != "parsed":
        return parsed
    envelope = _object(token, ("header", "claims"))
    head = _exact(envelope["header"], ("alg", "typ", "kid"))
    if head["typ"] != "JWT":
        return _skip("header", "typ")
    alg = _text(head["alg"], 8)
    if alg not in parsed["algs"]:
        return _skip("header", "alg")
    kid = _text(head["kid"], 40, 4)
    if KID.match(kid) is None:
        _fail()
    state = dict(parsed)
    state.update(
        {
            "state": "headed",
            "stage": "header",
            "stages": list(STAGES[:2]),
            "alg": alg,
            "kid": kid,
        }
    )
    return state


def check_claims(headed, claims):
    """Check issuer, audience, authorized party and subject."""
    if headed.get("state") != "headed":
        return headed
    cl = _object(claims, ("iss", "aud", "exp", "nbf", "iat", "sub"), ("azp", "nonce"))
    iss = _text(cl["iss"], 64)
    if iss not in headed["issuers"]:
        return _skip("claims", "iss")
    if isinstance(cl["aud"], str):
        audiences = [_text(cl["aud"], 96)]
    else:
        audiences = [_text(item, 96) for item in _items(cl["aud"], 1, MAX_AUD)]
        if len(set(audiences)) != len(audiences):
            _fail()
    if headed["client_id"] not in audiences:
        return _skip("claims", "aud")
    azp = cl.get("azp")
    if len(audiences) > 1:
        if azp is None:
            return _skip("claims", "azp")
        azp_text = _text(azp, 32)
        if azp_text != headed["client_id"]:
            return _skip("claims", "azp")
    elif azp is not None:
        azp_text = _text(azp, 32)
        if azp_text != headed["client_id"]:
            return _skip("claims", "azp")
    else:
        azp_text = None
    subject = _text(cl["sub"], 64)
    if SUB.match(subject) is None:
        _fail()
    exp = _int(cl["exp"], 0, 2 ** 31)
    nbf = _int(cl["nbf"], 0, 2 ** 31)
    iat = _int(cl["iat"], 0, 2 ** 31)
    nonce = cl.get("nonce")
    if nonce is not None and not isinstance(nonce, str):
        _fail()
    state = dict(headed)
    state.update(
        {
            "state": "claimed",
            "stage": "claims",
            "stages": list(STAGES[:3]),
            "iss": iss,
            "audiences": audiences,
            "azp": azp_text,
            "sub": subject,
            "exp": exp,
            "nbf": nbf,
            "iat": iat,
            "nonce": nonce,
        }
    )
    return state


def check_temporal(claimed, now):
    """Check expiry, not-before and issue age against the clock skew."""
    if claimed.get("state") != "claimed":
        return claimed
    stamp = _int(now, 0, 2 ** 31)
    skew = claimed["skew"]
    if stamp >= claimed["exp"] + skew:
        return _skip("temporal", "expired")
    if stamp + skew < claimed["nbf"]:
        return _skip("temporal", "not_yet")
    if claimed["iat"] < stamp - claimed["max_age"] - skew:
        return _skip("temporal", "age")
    if claimed["iat"] > stamp + skew:
        return _skip("temporal", "age")
    state = dict(claimed)
    state.update(
        {
            "state": "timed",
            "stage": "temporal",
            "stages": list(STAGES[:4]),
            "stamp": stamp,
        }
    )
    return state


def check_nonce(timed, expected, used):
    """Prove the login nonce was minted for this request and never spent."""
    if timed.get("state") != "timed":
        return timed
    want = _text(expected, 64, 16)
    if NONCE.match(want) is None:
        _fail()
    presented = timed["nonce"]
    if presented is None:
        if timed["require_nonce"]:
            return _skip("nonce", "missing")
        entries = _items(used, 0, 64)
        for item in entries:
            _text(item, 64, 16)
        state = dict(timed)
        state.update({"state": "fresh", "stage": "nonce", "stages": list(STAGES[:5]), "spent": []})
        return state
    text = _text(presented, 64, 16)
    if NONCE.match(text) is None:
        _fail()
    if text != want:
        return _skip("nonce", "mismatch")
    entries = _items(used, 0, 64)
    spent = []
    for item in entries:
        spent.append(_text(item, 64, 16))
    if text in spent:
        return _skip("nonce", "replay")
    state = dict(timed)
    state.update(
        {
            "state": "fresh",
            "stage": "nonce",
            "stages": list(STAGES[:5]),
            "nonce": text,
            "spent": spent,
        }
    )
    return state


def finish_login(fresh, session):
    """Create the session only for the subject and freshness the token proved."""
    if fresh.get("state") != "fresh":
        return fresh
    sess = _exact(session, ("sub", "auth_time", "amr"))
    subject = _text(sess["sub"], 64)
    if SUB.match(subject) is None:
        _fail()
    if subject != fresh["sub"]:
        return _skip("finish", "subject")
    auth_time = _int(sess["auth_time"], 0, 2 ** 31)
    if auth_time > fresh["stamp"]:
        return _skip("finish", "auth_time")
    if auth_time < fresh["stamp"] - fresh["max_age"] - fresh["skew"]:
        return _skip("finish", "auth_time")
    methods = []
    for item in _items(sess["amr"], 1, MAX_AMR):
        if item not in AMR or item in methods:
            _fail()
        methods.append(item)
    material = "{}:{}:{}".format(fresh["client_id"], fresh["sub"], fresh["stamp"])
    return {
        "state": "issued",
        "stage": "finish",
        "stages": list(STAGES),
        "allowed": True,
        "session_id": "sess_" + hashlib.sha256(material.encode("ascii")).hexdigest()[:24],
        "sub": fresh["sub"],
        "amr": methods,
        "auth_time": auth_time,
        "expires_at": auth_time + fresh["max_age"],
    }


def run_login(document, token, now, expected, used, session):
    """Drive parse, header, claims, temporal, nonce and finish in order."""
    try:
        parsed = compile_rp(document)
    except (ValueError, TypeError):
        return _rejected("parse", "malformed_rp")
    try:
        headed = read_header(parsed, token)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("header", "malformed_header")
    if headed["state"] != "headed":
        return headed
    try:
        claimed = check_claims(headed, token["claims"])
    except (ValueError, TypeError, KeyError):
        return _rejected("claims", "malformed_claims")
    if claimed["state"] != "claimed":
        return claimed
    try:
        timed = check_temporal(claimed, now)
    except (ValueError, TypeError):
        return _rejected("temporal", "malformed_clock")
    if timed["state"] != "timed":
        return timed
    try:
        fresh = check_nonce(timed, expected, used)
    except (ValueError, TypeError):
        return _rejected("nonce", "malformed_nonce")
    if fresh["state"] != "fresh":
        return fresh
    try:
        return finish_login(fresh, session)
    except (ValueError, TypeError, KeyError):
        return _rejected("finish", "malformed_session")