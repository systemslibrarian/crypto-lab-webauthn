"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import json
import unittest
from collections import Counter

from kit_checks import ROOT, FrameChecks, oracle, run_game

CASES = json.loads((ROOT / "fixtures" / "attempts.json").read_text(encoding="utf-8"))["cases"]


class WebAuthnTests(FrameChecks, unittest.TestCase):
    EXERCISE = "which-check"
    SOLUTION = STARTER = "which_check.py"
    # This program never compares the counts, so it does not see the copied passkey.
    CONTROL = ('login["count"] <= last', "False")
    WRONG_ITEMS = (True, 1, None, "rejected", "Accepted", ["accepted"])

    def wrong(self, answer):
        return "accepted" if answer != "accepted" else "counter"

    def test_attempts_worked_out_by_hand_are_reproduced(self):
        for one in CASES:
            with self.subTest(one["why"]):
                self.assertEqual([outcome.answer for outcome in oracle.run_attempts(one["info"])], one["answers"])
                self.assertEqual(oracle.read_scenario(one["info"]), one["answers"])
                game = oracle.create_game(self.EXERCISE, one["info"])
                self.assertEqual(self.program()(run_game.open_oracle(game)[0]), one["answers"])

    def test_three_more_careless_programs_never_win(self):
        for change in (('same_challenge = login["challenge"] == one["server_challenge"]', 'same_challenge = one["action"] == "sign"'),
                       ('login["count"] <= last', '(login["count"] <= last or one.get("device") == "copy")'),
                       ('login["origin"] != info["expected_origin"]', '"example.com" not in login["origin"]')):
            careless = self.program(*change)
            self.assertFalse(any(run_game.play(careless, self.EXERCISE).won for _ in range(20)))

    def test_every_scenario_makes_sense_and_no_list_of_answers_is_common(self):
        lists = Counter()
        for _ in range(2000):
            info = oracle.draw_scenario()
            self.assertEqual(info["server_count"], info["original_count"])
            self.assertEqual([one["attempt"] for one in info["attempts"]], list(range(1, 9)))
            signed, given = {}, set()
            for one in info["attempts"]:
                if one["action"] == "sign":
                    self.assertNotIn(one["server_challenge"], given)
                    self.assertIn((one["origin"], one["rp_id"]), oracle.PAGES)
                    if one["rp_id"] == info["expected_rp_id"]:
                        signed[one["attempt"]] = one["server_challenge"]
                else:
                    self.assertIn(one["of_attempt"], signed)
                    old = one["server_challenge"] in given
                    self.assertEqual(old, one["server_challenge"] == signed[one["of_attempt"]])
                    self.assertFalse(old and one["action"] == "replay_edited")
                given.add(one["server_challenge"])
            right = oracle.read_scenario(info)
            self.assertIn("accepted", right)
            self.assertGreaterEqual(len(set(right)), 5)
            self.assertLessEqual(max(map(right.count, right)), 3)
            for careless in oracle.CARELESS:
                self.assertNotEqual(right, oracle.read_scenario(info, **{careless: True}))
            lists[tuple(right)] += 1
        self.assertLess(lists.most_common(1)[0][1], 12)

    def test_a_signature_verifies_only_for_its_key_and_its_message(self):
        private, public = oracle.new_key()
        signature = oracle.sign(private, b"a message")
        self.assertTrue(oracle.verify(public, b"a message", signature))
        self.assertFalse(oracle.verify(public, b"another message", signature))
        self.assertFalse(oracle.verify(oracle.new_key()[1], b"a message", signature))
        self.assertFalse(oracle.verify(public, b"a message", (signature[0], signature[1] + 1)))
        self.assertEqual((pow(2, oracle.Q, oracle.P), pow(3, oracle.P - 1, oracle.P), pow(3, oracle.Q - 1, oracle.Q)), (1, 1, 1))


if __name__ == "__main__":
    unittest.main()
