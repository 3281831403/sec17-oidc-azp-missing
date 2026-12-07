"""Public acceptance tests for authorized-party enforcement."""

from __future__ import annotations

import pytest

from oidcguard import (
    STAGES,
    check_claims,
    check_nonce,
    check_temporal,
    compile_rp,
    finish_login,
    profile,
    read_header,
    run_login,
)

CLIENT = "app-7f3a2b"
ISS = "https://issuer.example"
KID = "kid-2024"
NONCE = "n" * 16
SUB = "user-1a2b"


def rp(**over):
    raw = {
        "client_id": CLIENT,
        "issuers": [ISS],
        "algs": ["RS256"],
        "skew": 5,
        "max_age": 300,
        "require_nonce": True,
    }
    raw.update(over)
    return {"rp": raw}


def token(**over):
    head = {"alg": "RS256", "typ": "JWT", "kid": KID}
    claims = {
        "iss": ISS,
        "aud": CLIENT,
        "exp": 1200,
        "nbf": 900,
        "iat": 950,
        "sub": SUB,
        "nonce": NONCE,
    }
    for key, value in over.items():
        if key in ("alg", "typ", "kid"):
            head[key] = value
        else:
            claims[key] = value
    return {"header": head, "claims": claims}


def parsed(**over):
    return compile_rp(rp(**over))


def headed(**over):
    return read_header(parsed(), token(**over))


def claimed(**over):
    return check_claims(headed(), token(**over)["claims"])


def timed(**over):
    return check_temporal(claimed(**over), 1000)


def fresh(**over):
    return check_nonce(timed(), NONCE, [])


def session(**over):
    raw = {"sub": SUB, "auth_time": 980, "amr": ["pwd"]}
    raw.update(over)
    return raw


def test_registration_windows_are_enforced():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["skew"] == [0, 120]
    assert compile_rp(rp(skew=120))["skew"] == 120
    with pytest.raises(ValueError):
        compile_rp(rp(skew=121))
    with pytest.raises(ValueError):
        compile_rp(rp(algs=["RS256", "RS256"]))


def test_header_must_match_registered_algorithm_and_type():
    assert headed()["state"] == "headed" and headed()["stages"] == ["parse", "header"]

    other = read_header(parsed(), token(alg="ES256"))
    assert other["state"] == "skipped" and other["reason"] == "alg"

    lower = read_header(parsed(), token(typ="jwt"))
    assert lower["state"] == "skipped" and lower["reason"] == "typ"


def test_authorized_party_is_required_for_several_audiences():
    both = [CLIENT, "other-app"]
    missing = check_claims(headed(), token(aud=both)["claims"])
    assert missing["state"] == "skipped" and missing["reason"] == "azp"
    assert missing["stages"] == ["parse", "header", "claims"]

    upper = check_claims(headed(), token(aud=both, azp=CLIENT.upper())["claims"])
    assert upper["state"] == "skipped" and upper["reason"] == "azp"

    good = check_claims(headed(), token(aud=both, azp=CLIENT)["claims"])
    assert good["state"] == "claimed" and good["audiences"] == both


def test_temporal_window_uses_skew_on_both_edges():
    assert timed()["state"] == "timed"
    late = check_temporal(claimed(exp=995), 1000)
    assert late["state"] == "skipped" and late["reason"] == "expired"

    early = check_temporal(claimed(nbf=1005), 1000)
    assert early["state"] == "timed" and early["stamp"] == 1000

    far = check_temporal(claimed(nbf=1006), 1000)
    assert far["state"] == "skipped" and far["reason"] == "not_yet"


def test_nonce_is_case_sensitive_and_never_spent_twice():
    assert fresh()["state"] == "fresh" and fresh()["stages"] == list(STAGES[:5])

    swapped = check_nonce(timed(nonce="N" * 16), NONCE, [])
    assert swapped["state"] == "skipped" and swapped["reason"] == "mismatch"

    reused = check_nonce(timed(), NONCE, [NONCE, "z" * 16])
    assert reused["state"] == "skipped" and reused["reason"] == "replay"

    completed = finish_login(fresh(), session())
    assert completed["state"] == "issued" and completed["stages"] == list(STAGES)
    assert run_login(rp(), token(), 1000, NONCE, [], session())["state"] == "issued"