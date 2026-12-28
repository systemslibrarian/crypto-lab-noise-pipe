"""The Noise Pipe game: six attacks on Noise handshakes, each with its own pattern.

Your job is to predict which attacks succeed.

This file is a separate Python version of the game on the page. The handshake follows the Noise
specification, revision 34: X25519 (RFC 7748), HKDF and SHA-256 are real and written in plain Python.
Python has no AES-256-GCM of its own, so records are sealed with HMAC-SHA-256 instead. A sealed record
still opens only with the right key, the right counter and the right handshake hash.
"""

import hashlib
import hmac
import secrets

from labkit.scenario import Game, Outcome, Round, draw_answers, shuffled, yes_or_no

EXERCISES = ("which-attacks-succeed",)
CASES = ["A1", "A2", "A3", "A4", "A5", "A6"]
LEAST = 2  # at least this many attacks succeed, and at least this many fail

RULES = yes_or_no("attack", "True if the attack succeeds, False if not.", "that it succeeds", "that it fails")


# ---------- The thirteen patterns of the page (Noise specification, sections 7.5 and 9) ----------
# The initiator sends the first message, and then the two sides take turns.

def _pattern(known_before, *messages):
    return {"known_before": known_before.split(), "messages": [message.split() for message in messages]}


PATTERNS = {
    "NN": _pattern("", "e", "e ee"),
    "NK": _pattern("responder_static", "e es", "e ee"),
    "NX": _pattern("", "e", "e ee s es"),
    "KN": _pattern("initiator_static", "e", "e ee se"),
    "KK": _pattern("initiator_static responder_static", "e es ss", "e ee se"),
    "KX": _pattern("initiator_static", "e", "e ee se s es"),
    "XN": _pattern("", "e", "e ee", "s se"),
    "XK": _pattern("responder_static", "e es", "e ee", "s se"),
    "XX": _pattern("", "e", "e ee s es", "s se"),
    "IN": _pattern("", "e s", "e ee se"),
    "IK": _pattern("responder_static", "e es s ss", "e ee se"),
    "IX": _pattern("", "e s", "e ee se s es"),
    "IKpsk2": _pattern("responder_static", "e es s ss", "e ee se psk"),
}

# The two private keys behind each Diffie-Hellman token. Either one is enough to compute it.
DH_KEYS = {
    "ee": ("initiator_ephemeral", "responder_ephemeral"),
    "es": ("initiator_ephemeral", "responder_static"),
    "se": ("initiator_static", "responder_ephemeral"),
    "ss": ("initiator_static", "responder_static"),
}


def keys_of(name):
    """The secrets that exist in one session of this pattern."""
    tokens = [token for message in PATTERNS[name]["messages"] for token in message]
    used = {key for token in tokens for key in DH_KEYS.get(token, ())}
    return [key for key in ("initiator_static", "responder_static", "initiator_ephemeral", "responder_ephemeral") if key in used] \
        + ["psk"] * ("psk" in tokens)


# ---------- X25519 (RFC 7748), HKDF, and a sealed record ----------

FIELD = 2**255 - 19


def x25519(private, public):
    """The Montgomery ladder of RFC 7748, section 5. Both arguments are 32 bytes."""
    scalar = int.from_bytes(private, "little") & ~(7 | 1 << 255) | 1 << 254
    x1 = int.from_bytes(public, "little") % 2**255
    x2, z2, x3, z3 = 1, 0, x1, 1
    for bit in range(254, -1, -1):
        if scalar >> bit & 1:
            x2, z2, x3, z3 = _step(x1, x3, z3, x2, z2)
            x2, z2, x3, z3 = x3, z3, x2, z2
        else:
            x2, z2, x3, z3 = _step(x1, x2, z2, x3, z3)
    return (x2 * pow(z2, FIELD - 2, FIELD) % FIELD).to_bytes(32, "little")


def _step(x1, x2, z2, x3, z3):
    """Double the first point and add the two points."""
    a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
    aa, bb, da, cb = a * a % FIELD, b * b % FIELD, d * a % FIELD, c * b % FIELD
    e = aa - bb
    return aa * bb % FIELD, e * (aa + 121665 * e) % FIELD, (da + cb) ** 2 % FIELD, x1 * (da - cb) ** 2 % FIELD


def public_of(private):
    return x25519(private, (9).to_bytes(32, "little"))


def hkdf(chaining_key, material, outputs):
    """HKDF as the Noise specification uses it (section 4.3)."""
    temp, block, blocks = hmac.digest(chaining_key, material, "sha256"), b"", []
    for number in range(1, outputs + 1):
        block = hmac.digest(temp, block + bytes([number]), "sha256")
        blocks.append(block)
    return blocks


class BadTag(Exception):
    """The record does not belong to this key, counter and handshake hash."""


def seal(key, counter, bound, text):
    return _stream(key, counter, text) + _tag(key, counter, bound, _stream(key, counter, text))


def unseal(key, counter, bound, record):
    body, tag = record[:-16], record[-16:]
    if not hmac.compare_digest(tag, _tag(key, counter, bound, body)):
        raise BadTag
    return _stream(key, counter, body)


def _stream(key, counter, text):
    pad = b"".join(hmac.digest(key, b"stream" + bytes([counter, block]), "sha256") for block in range(len(text) // 32 + 1))
    return bytes(a ^ b for a, b in zip(text, pad))


def _tag(key, counter, bound, body):
    return hmac.digest(key, b"tag" + bytes([counter, len(bound)]) + bound + body, "sha256")[:16]


# ---------- One side of a handshake (Noise specification, section 5) ----------

class Party:
    """The initiator, the responder, or an attacker who only reads.

    `private` and `public` are the keys this party holds, by name. A party that lacks a secret puts
    32 random bytes in its place, because a guess is all it has.
    """

    def __init__(self, name, private, public, psk=None):
        self.pattern, self.private, self.psk = PATTERNS[name], dict(private), psk
        self.public = {**public, **{key: public_of(value) for key, value in private.items()}}
        self.has_psk_token = "psk" in keys_of(name)
        protocol = f"Noise_{name}_25519_AESGCM_SHA256".encode()
        self.hash = protocol.ljust(32, b"\0") if len(protocol) <= 32 else hashlib.sha256(protocol).digest()
        self.chain, self.key, self.counter, self.number = self.hash, None, 0, 0
        self._mix_hash(b"")
        for key in self.pattern["known_before"]:
            self._mix_hash(self.public[key])

    def _mix_hash(self, data):
        self.hash = hashlib.sha256(self.hash + data).digest()

    def _mix_key(self, material):
        self.chain, self.key = hkdf(self.chain, material, 2)
        self.counter = 0

    def _agree(self, token):
        """Steps for a token that both sides compute alone: a Diffie-Hellman value or the PSK."""
        if token == "psk":
            self.chain, extra, key = hkdf(self.chain, self.psk or secrets.token_bytes(32), 3)
            self._mix_hash(extra)
            self.key, self.counter = key, 0
            return
        one, other = DH_KEYS[token]
        if one in self.private and other in self.public:
            self._mix_key(x25519(self.private[one], self.public[other]))
        elif other in self.private and one in self.public:
            self._mix_key(x25519(self.private[other], self.public[one]))
        else:
            self._mix_key(secrets.token_bytes(32))

    def _seal(self, text):
        out = text if self.key is None else seal(self.key, self.counter, self.hash, text)
        self.counter += self.key is not None
        self._mix_hash(out)
        return out

    def _open(self, data):
        text = data if self.key is None else unseal(self.key, self.counter, self.hash, data)
        self.counter += self.key is not None
        self._mix_hash(data)
        return text

    def _next(self):
        tokens = self.pattern["messages"][self.number]
        self.number += 1
        return "responder" if self.number % 2 == 0 else "initiator", tokens

    def write(self, payload=b""):
        """Send the next message: a list of its parts."""
        sender, tokens = self._next()
        parts = []
        for token in tokens:
            if token == "e":
                ephemeral = f"{sender}_ephemeral"
                self.private.setdefault(ephemeral, secrets.token_bytes(32))
                self.public[ephemeral] = public_of(self.private[ephemeral])
                parts.append(self.public[ephemeral])
                self._mix_hash(parts[-1])
                if self.has_psk_token:
                    self._mix_key(parts[-1])
            elif token == "s":
                parts.append(self._seal(self.public[f"{sender}_static"]))
            else:
                self._agree(token)
        return [*parts, self._seal(payload)]

    def read(self, message):
        """Read the next message and return its payload. A wrong key raises BadTag."""
        sender, tokens = self._next()
        parts = iter(message)
        for token in tokens:
            if token == "e":
                self.public[f"{sender}_ephemeral"] = part = next(parts)
                self._mix_hash(part)
                if self.has_psk_token:
                    self._mix_key(part)
            elif token == "s":
                self.public[f"{sender}_static"] = self._open(next(parts))
            else:
                self._agree(token)
        return self._open(next(parts))

    def split(self):
        """The two transport keys: initiator to responder, and back."""
        return hkdf(self.chain, b"", 2)


# ---------- Running one attack ----------

RECORD = b"noise-pipe transport record"


def _session(name):
    """Fresh secrets for one honest session, and the two parties that hold them."""
    secret = {key: secrets.token_bytes(32) for key in keys_of(name)}
    known = {key: public_of(secret[key]) for key in PATTERNS[name]["known_before"]}
    sides = [Party(name, {key: value for key, value in secret.items() if key.startswith(side)}, known, secret.get("psk"))
             for side in ("initiator", "responder")]
    return secret, known, sides


def _run_swap(name, stolen):
    """The attacker answers as the responder. The initiator holds the attacker's public key."""
    secret, known, (initiator, _) = _session(name)
    attacker_key = secrets.token_bytes(32)
    initiator.public["responder_static"] = public_of(attacker_key)
    initiator = Party(name, initiator.private, initiator.public, secret.get("psk"))
    guess = secrets.token_bytes(32) if "psk" in secret else None
    attacker = Party(name, {"responder_static": attacker_key, "responder_ephemeral": secrets.token_bytes(32)},
                     {key: value for key, value in known.items() if key != "responder_static"},
                     secret["psk"] if "psk" in stolen else guess)
    sides = [initiator, attacker]
    try:
        for number in range(len(PATTERNS[name]["messages"])):
            sides[1 - number % 2].read(sides[number % 2].write())
        return unseal(attacker.split()[0], 0, b"", seal(initiator.split()[0], 0, b"", RECORD)) == RECORD
    except BadTag:
        return False


def _run_replay(name, target):
    """Send recorded messages of the initiator to the responder again, in a new session."""
    secret, known, (initiator, responder) = _session(name)
    recorded = []
    for number in range(len(PATTERNS[name]["messages"])):
        sides = (initiator, responder) if number % 2 == 0 else (responder, initiator)
        recorded.append(sides[0].write())
        sides[1].read(recorded[-1])
    fresh = Party(name, {key: value for key, value in secret.items() if key == "responder_static"}, known, secret.get("psk"))
    try:
        fresh.read(recorded[0])
        if target == "message_3":
            fresh.write()  # the attacker cannot use this answer, it only has the old message 3
            fresh.read(recorded[2])
        return True
    except BadTag:
        return False


def _run_compromise(name, target, stolen):
    """Record a whole session, take the stolen secrets, and try to read the target."""
    secret, known, (initiator, responder) = _session(name)
    count, recorded = len(PATTERNS[name]["messages"]), []
    texts = [f"payload of message {number + 1}".encode() for number in range(count)]
    for number, text in enumerate(texts):
        sides = (initiator, responder) if number % 2 == 0 else (responder, initiator)
        recorded.append(sides[0].write(text))
        assert sides[1].read(recorded[-1]) == text
    record = seal(initiator.split()[0], 0, b"", RECORD)
    listener = Party(name, {key: secret[key] for key in stolen if key != "psk"}, known, secret["psk"] if "psk" in stolen else None)
    try:
        for number in range(count):
            text = listener.read(recorded[number])
            if target == f"message_{number + 1}":
                return text == texts[number]
        return unseal(listener.split()[0], 0, b"", record) == RECORD
    except BadTag:
        return False


def run_attack(one):
    """Run one attack for real and report whether it succeeded."""
    name, stolen = one["pattern"], one["stolen"]
    where = "the transport record" if one["target"] == "transport" else f"message {one['target'][-1]}"
    if one["attack"] == "static_key_swap":
        won = _run_swap(name, stolen)
        why = (f"The {name} handshake finished with the attacker, and the attacker opened the first record of the initiator."
               if won else f"The {name} handshake stopped at message 2, because the attacker did not have the pre-shared key.")
    elif one["attack"] == "replay":
        won = _run_replay(name, one["target"])
        why = (f"The responder accepted the recorded {where} of {name}. Nothing in it depends on a fresh key of the responder."
               if won else f"The responder refused the recorded {where} of {name}. It was sealed for an older ephemeral key of the responder.")
    else:
        won = _run_compromise(name, one["target"], stolen)
        needed = tokens_until(name, one["target"])
        missing = [token for token in needed if not known_token(token, stolen)]
        if not needed:
            why = f"The payload of {where} of {name} was sent before any shared secret existed, so it was in the clear."
        elif won:
            why = f"The attacker opened {where} of {name}. The stolen secrets gave it every value that it needed: {', '.join(needed)}."
        else:
            why = f"The attacker could not open {where} of {name}. It could not compute {' and '.join(missing)}."
    return Outcome(won, why)


# ---------- Working a case out on paper, and drawing a game ----------

def tokens_until(name, target):
    """The secret tokens that are in the key when this target is sealed."""
    messages = PATTERNS[name]["messages"]
    count = len(messages) if target == "transport" else int(target[-1])
    return [token for message in messages[:count] for token in message if token not in ("e", "s")]


def known_token(token, stolen):
    return token in stolen if token == "psk" else any(key in stolen for key in DH_KEYS[token])


def read_case(one):
    """The right answer, and what three careless rules say."""
    name, stolen = one["pattern"], one["stolen"]
    if one["attack"] == "static_key_swap":
        return ("psk" not in keys_of(name) or "psk" in stolen,) * 4
    if one["attack"] == "replay":
        return (one["target"] == "message_1",) * 4
    needed = tokens_until(name, one["target"])
    known = [known_token(token, stolen) for token in needed]
    last = len(PATTERNS[name]["messages"]) - 1 if one["target"] == "transport" else int(one["target"][-1]) - 1
    own = [known_token(token, stolen) for token in PATTERNS[name]["messages"][last] if token not in ("e", "s")]
    return (all(known),
            not known or any(known),  # one computed value is enough
            not known,                # a theft after the session never helps ("forward secrecy")
            all(own))                 # looks only at the tokens of the target message


def _random_case(attack):
    if attack == "static_key_swap":
        name = "IKpsk2" if secrets.randbelow(2) else secrets.choice(["NK", "KK", "XK", "IK"])
        return {"pattern": name, "attack": attack, "target": "transport",
                "stolen": ["psk"] if name == "IKpsk2" and secrets.randbelow(2) else []}
    if attack == "replay":
        target = secrets.choice(["message_1", "message_3"])
        names = [name for name, one in PATTERNS.items() if target == "message_1" or len(one["messages"]) == 3]
        return {"pattern": secrets.choice(names), "attack": attack, "target": target, "stolen": []}
    name = secrets.choice(list(PATTERNS))
    targets = [f"message_{number + 1}" for number in range(len(PATTERNS[name]["messages"]))] + ["transport"]
    keys = keys_of(name)
    stolen = shuffled(keys)[:1 + secrets.randbelow(min(3, len(keys)))]
    return {"pattern": name, "attack": attack, "target": secrets.choice(targets), "stolen": [key for key in keys if key in stolen]}


def draw_cases():
    """Draw the answers first, then six attacks that have them and that catch every careless rule."""
    answers = draw_answers(len(CASES), LEAST)
    while True:
        extra = secrets.choice(["static_key_swap", "replay", "compromise"])
        found = [_random_case(attack) for attack in ("static_key_swap", "replay", "compromise", "compromise", "compromise", extra)]
        columns = list(zip(*(read_case(one) for one in found)))
        in_the_clear = sum(one["attack"] == "compromise" and not tokens_until(one["pattern"], one["target"]) for one in found)
        if sum(columns[0]) != sum(answers) or columns[0] in columns[1:] or in_the_clear > 1:
            continue
        if len({(one["pattern"], one["attack"], one["target"]) for one in found}) < len(found):
            continue
        yes = shuffled([one for one, right in zip(found, columns[0]) if right])
        no = shuffled([one for one, right in zip(found, columns[0]) if not right])
        return [{"case": name, **(yes if answer else no).pop()} for name, answer in zip(CASES, answers)]


def create_game(exercise, cases=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    cases = cases or draw_cases()
    used = {one["pattern"] for one in cases}
    info = {"cases": cases, "patterns": {name: PATTERNS[name] for name in PATTERNS if name in used}}
    return Game(RULES, Round(info, [f"attack {one['case']}" for one in cases], lambda: [run_attack(one) for one in cases]))
