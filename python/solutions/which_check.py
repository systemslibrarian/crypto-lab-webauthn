def predict(scenario) -> list[str]:
    info = scenario.info()
    counts = {"original": info["original_count"], "copy": info["copy_count"]}  # each device counts alone
    last = info["server_count"]  # the highest count that the server has accepted
    signed = {}                  # what was signed in each attempt, for the replays

    answers = []
    for one in info["attempts"]:
        if one["action"] == "sign":
            if one["rp_id"] != info["expected_rp_id"]:
                answers.append("refused")  # the passkey belongs to another site
                continue
            counts[one["device"]] += 1     # every signature counts, even if the server rejects it
            login = {"challenge": one["server_challenge"], "origin": one["origin"], "count": counts[one["device"]]}
            signed[one["attempt"]] = login
        else:
            login = signed[one["of_attempt"]]  # a replay brings back exactly what was signed then

        # Now do the checks in the order of the server. The first one that fails is the answer.
        same_challenge = login["challenge"] == one["server_challenge"]
        if one["action"] != "replay_edited" and not same_challenge:
            answers.append("challenge")
        elif login["origin"] != info["expected_origin"]:
            answers.append("origin")
        elif not same_challenge:
            answers.append("signature")    # the challenge was changed after signing
        elif login["count"] <= last:
            answers.append("counter")
        else:
            answers.append("accepted")
            last = login["count"]          # only an accepted login changes the server's count
    return answers
