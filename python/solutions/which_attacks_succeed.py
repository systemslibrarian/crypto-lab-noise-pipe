# The two private keys behind each Diffie-Hellman token. Either one of them is enough.
KEYS = {
    "ee": ["initiator_ephemeral", "responder_ephemeral"],
    "es": ["initiator_ephemeral", "responder_static"],
    "se": ["initiator_static", "responder_ephemeral"],
    "ss": ["initiator_static", "responder_static"],
    "psk": ["psk"],
}


def predict(scenario) -> list[bool]:
    info = scenario.info()
    answers = []
    for one in info["cases"]:
        messages, stolen = info["patterns"][one["pattern"]]["messages"], one["stolen"]

        if one["attack"] == "static_key_swap":
            # The initiator trusts the swapped key. Only a pre-shared key can still stop the attacker.
            uses_psk = any("psk" in message for message in messages)
            succeeds = not uses_psk or "psk" in stolen
        elif one["attack"] == "replay":
            # Message 1 is made before the responder has sent anything, so nothing shows that it is old.
            # Message 3 is sealed with a key that contains the ephemeral key of the old session.
            succeeds = one["target"] == "message_1"
        else:
            # The key grows with every token. Collect all tokens up to the target.
            count = len(messages) if one["target"] == "transport" else int(one["target"][-1])
            tokens = [token for message in messages[:count] for token in message if token in KEYS]
            # The attacker needs every one of them. With no token at all, there is no key yet.
            succeeds = all(any(key in stolen for key in KEYS[token]) for token in tokens)
        answers.append(succeeds)
    return answers
