def predict(scenario) -> list[bool]:
    info = scenario.info()

    answers = []
    for one in info["cases"]:
        pattern = info["patterns"][one["pattern"]]
        print(one["case"], one["attack"], "on", one["pattern"], "target:", one["target"], "stolen:", one["stolen"])
        print("   known before:", pattern["known_before"], " messages:", pattern["messages"])

        if one["attack"] == "static_key_swap":
            succeeds = False  # TODO: what could still stop an attacker who holds the matching private key?
        elif one["attack"] == "replay":
            succeeds = False  # TODO: can the responder see that this message is old?
        else:
            succeeds = False  # TODO: which secrets are in the key that protects the target?
        answers.append(succeeds)

    # One answer for each attack, in this order: True if the attack succeeds.
    # For now this says that every attack fails.
    return answers
