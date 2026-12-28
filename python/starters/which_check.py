def predict(scenario) -> list[str]:
    info = scenario.info()
    print("the server expects", info["expected_origin"], "and RP ID", info["expected_rp_id"])
    print("counts: server", info["server_count"], "- original", info["original_count"], "- copy", info["copy_count"])

    answers = []
    for one in info["attempts"]:
        print(one)
        # TODO: decide what happens to this attempt. Go through the steps in their order:
        # does the authenticator sign, and which check of the server fails first?
        # The words are "accepted", "refused", "challenge", "origin", "signature" and "counter".
        answers.append("accepted")

    # One answer for each attempt, in this order.
    # For now this says that every login is accepted.
    return answers
