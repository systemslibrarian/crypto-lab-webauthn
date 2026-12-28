"""The WebAuthn game: one passkey, one server, and eight login attempts in a row.

Your job is to predict what happens to every attempt, and which check stops it.

This file is a separate Python version of the game on the page. The page signs with ECDSA P-256.
Python's standard library has no signatures, so this kit has a small Schnorr signature. A signature
still verifies only under the passkey that made it, and only for the exact data that was signed.
"""

import hashlib
import json
import secrets

from labkit.scenario import Game, Outcome, Round, Rules, shuffled

EXERCISES = ("which-check",)
ATTEMPTS = 8
WORDS = {
    "accepted": "that the server accepts it",
    "refused": "that the authenticator refuses to sign",
    "challenge": "that the challenge check stops it",
    "origin": "that the origin check stops it",
    "signature": "that the signature check stops it",
    "counter": "that the counter check stops it",
}
ORIGIN, RP_ID = "https://example.com", "example.com"
SHAPE = "one of " + ", ".join(f'"{word}"' for word in WORDS) + "."


def _read(item, place):
    if not isinstance(item, str) or item not in WORDS:
        raise TypeError(f"Item {place} of your list is not a known answer. Each item must be {SHAPE}")
    return item


RULES = Rules("login attempt", SHAPE, _read, lambda prediction, answer: prediction == answer, WORDS.__getitem__)


# ---------- A small Schnorr signature ----------

# The 768-bit group of RFC 2409, section 6.1: P and Q = (P - 1) / 2 are prime, and 2 has order Q.
# This size is fine for a game. It is too small to protect anything real.
P = int("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF", 16)
Q = (P - 1) // 2
G = 2


def _challenge(commitment, public, message):
    data = commitment.to_bytes(96, "big") + public.to_bytes(96, "big") + message
    return int.from_bytes(hashlib.sha256(data).digest(), "big")


def new_key():
    """Return (private, public)."""
    private = 1 + secrets.randbelow(Q - 1)
    return private, pow(G, private, P)


def sign(private, message):
    nonce = 1 + secrets.randbelow(Q - 1)
    commitment = pow(G, nonce, P)
    return commitment, (nonce + _challenge(commitment, pow(G, private, P), message) * private) % Q


def verify(public, message, signature):
    commitment, answer = signature
    return pow(G, answer, P) == commitment * pow(public, _challenge(commitment, public, message), P) % P


# ---------- Drawing a scenario ----------

def read_scenario(info, replay_is_challenge=False, counter_ignored=False, copy_always_caught=False, any_similar_origin=False,
                  rejected_not_counted=False):
    """Follow the attempts on paper and return the answers. The arguments make the careless versions."""
    counts, last, signed, answers = {"original": info["original_count"], "copy": info["copy_count"]}, info["server_count"], {}, []
    for one in info["attempts"]:
        if one["action"] == "sign":
            if one["rp_id"] != info["expected_rp_id"]:
                answers.append("refused")
                continue
            count = counts[one["device"]] + 1
            login = {"challenge": one["server_challenge"], "origin": one["origin"], "count": count, "device": one["device"]}
            signed[one["attempt"]], edited = login, False
        else:
            login = signed[one["of_attempt"]]
            edited = one["action"] == "replay_edited"
        good_origin = login["origin"] == info["expected_origin"] or any_similar_origin and "example.com" in login["origin"]
        if replay_is_challenge and one["action"] == "replay" or login["challenge"] != one["server_challenge"] and not edited:
            answer = "challenge"
        elif not good_origin:
            answer = "origin"
        elif edited and login["challenge"] != one["server_challenge"]:
            answer = "signature"
        elif copy_always_caught and login["device"] == "copy" or login["count"] <= last and not counter_ignored:
            answer = "counter"
        else:
            answer, last = "accepted", login["count"]
        if one["action"] == "sign" and not (rejected_not_counted and answer != "accepted"):
            counts[one["device"]] = count
        answers.append(answer)
    return answers


CARELESS = ("replay_is_challenge", "counter_ignored", "copy_always_caught", "any_similar_origin")
PAGES = (  # (origin, RP ID that the page asks for)
    [(ORIGIN, RP_ID)] * 9
    + [("https://examp1e-login.com", RP_ID), ("http://example.com", RP_ID), ("https://login.example.com", RP_ID)]
    + [("https://evil.com", "evil.com"), ("https://examp1e-login.com", "examp1e-login.com")])


def _random_scenario():
    start = 3 + secrets.randbelow(4)
    attempts, signed, newest = [], [], 0
    for number in range(1, ATTEMPTS + 1):
        newest += 1
        one = {"attempt": number, "action": "sign", "server_challenge": newest}
        kind = secrets.randbelow(10)
        if signed and kind < 4:
            of_attempt, challenge = secrets.choice(signed)
            one.update(action="replay" if kind < 2 else "replay_edited", of_attempt=of_attempt)
            if one["action"] == "replay" and secrets.randbelow(2):
                one["server_challenge"] = challenge  # a faulty server that hands out an old challenge again
                newest -= 1
        else:
            origin, rp_id = secrets.choice(PAGES)
            one.update(device=secrets.choice(["original", "original", "copy"]), origin=origin, rp_id=rp_id)
            if rp_id == RP_ID:
                signed.append((number, newest))
        attempts.append(one)
    return {"expected_origin": ORIGIN, "expected_rp_id": RP_ID, "original_count": start, "server_count": start,
            "copy_count": secrets.randbelow(start + 4), "attempts": attempts}


def draw_scenario():
    """At least five of the six answers appear, none more than three times, and every careless program is wrong somewhere."""
    while True:
        info = _random_scenario()
        right = read_scenario(info)
        if len(set(right)) < 5 or max(map(right.count, right)) > 3 or "accepted" not in right:
            continue
        if any(right == read_scenario(info, **{rule: True}) for rule in CARELESS):
            continue
        return info


# ---------- Running it ----------

class Authenticator:
    """Holds one passkey and counts its signatures. It signs only for the RP ID of the passkey."""

    def __init__(self, private, rp_id, count):
        self.private, self.rp_id, self.count = private, rp_id, count

    def get_assertion(self, challenge, origin, rp_id):
        if rp_id != self.rp_id:
            return None
        self.count += 1
        client = json.dumps({"type": "webauthn.get", "challenge": challenge, "origin": origin})
        signed = f"{hashlib.sha256(rp_id.encode()).hexdigest()}|{self.count}|"
        return {"authenticator": signed, "client": client, "signature": sign(self.private, _signed_bytes(signed, client))}


def _signed_bytes(authenticator, client):
    return (authenticator + hashlib.sha256(client.encode()).hexdigest()).encode()


class Server:
    """Keeps the public key and the last accepted count. It reports the first check that fails."""

    def __init__(self, public, origin, rp_id, last):
        self.public, self.origin, self.rp_id, self.last = public, origin, rp_id, last

    def check(self, login, challenge):
        client = json.loads(login["client"])
        rp_hash, count, _ = login["authenticator"].split("|")
        if client["challenge"] != challenge:
            return "challenge"
        if client["origin"] != self.origin:
            return "origin"
        if rp_hash != hashlib.sha256(self.rp_id.encode()).hexdigest():
            return "rp_id"
        if not verify(self.public, _signed_bytes(login["authenticator"], login["client"]), login["signature"]):
            return "signature"
        if int(count) <= self.last:
            return "counter"
        self.last = int(count)
        return "accepted"


def run_attempts(info):
    """Play the attempts in order, with real signatures and a server that remembers the last count."""
    private, public = new_key()
    devices = {"original": Authenticator(private, info["expected_rp_id"], info["original_count"]),
               "copy": Authenticator(private, info["expected_rp_id"], info["copy_count"])}
    server = Server(public, info["expected_origin"], info["expected_rp_id"], info["server_count"])
    challenges, signed, outcomes = {}, {}, []
    for one in info["attempts"]:
        number, last = one["attempt"], server.last
        challenge = challenges.setdefault(one["server_challenge"], secrets.token_hex(32))
        if one["action"] == "sign":
            login = signed[number] = devices[one["device"]].get_assertion(challenge, one["origin"], one["rp_id"])
        else:
            login = dict(signed[one["of_attempt"]])
            if one["action"] == "replay_edited":
                login["client"] = json.dumps({**json.loads(login["client"]), "challenge": challenge})
        if login is None:
            outcomes.append(Outcome("refused", f"The passkey belongs to {info['expected_rp_id']}, so the authenticator refused to sign for {one['rp_id']}."))
            continue
        answer = server.check(login, challenge)
        count = login["authenticator"].split("|")[1]
        why = {
            "challenge": f"The login was signed for another challenge than number {one['server_challenge']}, so the challenge check stopped it.",
            "origin": f"The browser was on {json.loads(login['client'])['origin']}, not on {info['expected_origin']}, so the origin check stopped it.",
            "rp_id": "The login was signed for another relying party, so the RP ID check stopped it.",
            "signature": "The challenge was changed after signing, so the signature no longer fits and the signature check stopped it.",
            "counter": f"The signed count is {count} and the last accepted count is {last}, so the counter check stopped it.",
            "accepted": f"The signed count {count} is higher than the last accepted count {last} and every other check passed, so the server accepted it.",
        }[answer]
        outcomes.append(Outcome(answer, why))
    return outcomes


def create_game(exercise, info=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    info = info or draw_scenario()
    return Game(RULES, Round(info, [f"attempt {one['attempt']}" for one in info["attempts"]], lambda: run_attempts(info)))
