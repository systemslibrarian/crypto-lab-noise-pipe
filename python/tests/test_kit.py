"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import json
import unittest
from collections import Counter

from kit_checks import ROOT, FrameChecks, oracle, run_game

SCENARIOS = json.loads((ROOT / "fixtures" / "attacks.json").read_text(encoding="utf-8"))["scenarios"]


class NoisePipeTests(FrameChecks, unittest.TestCase):
    EXERCISE = "which-attacks-succeed"
    SOLUTION = STARTER = "which_attacks_succeed.py"
    # This program says that one computed value is enough to open the target.
    CONTROL = ("succeeds = all(any(", "succeeds = any(any(")
    WRONG_ITEMS = (1, 0, "True", None, [True])

    def test_attacks_worked_out_by_hand_are_reproduced(self):
        for scenario in SCENARIOS:
            with self.subTest(scenario["why"]):
                right = [one["succeeds"] for one in scenario["cases"]]
                cases = [{key: one[key] for key in ("case", "pattern", "attack", "target", "stolen")} for one in scenario["cases"]]
                self.assertEqual([oracle.run_attack(one).answer for one in cases], right)
                self.assertEqual([oracle.read_case(one)[0] for one in cases], right)
                game = oracle.create_game(self.EXERCISE, cases)
                self.assertEqual(self.program()(run_game.open_oracle(game)[0]), right)

    def test_every_game_makes_sense_and_all_answers_are_equally_likely(self):
        answers = Counter()
        for _ in range(3000):
            cases = oracle.draw_cases()
            self.assertEqual([one["case"] for one in cases], oracle.CASES)
            self.assertEqual({one["attack"] for one in cases}, {"static_key_swap", "replay", "compromise"})
            for one in cases:
                self.assertLessEqual(set(one["stolen"]), set(oracle.keys_of(one["pattern"])))
                self.assertEqual(one["attack"] == "compromise" and not one["stolen"], False)
                if one["target"] != "transport":
                    self.assertLessEqual(int(one["target"][-1]), len(oracle.PATTERNS[one["pattern"]]["messages"]))
            right, *careless = zip(*map(oracle.read_case, cases))
            self.assertNotIn(right, careless)
            answers[right] += 1
        # C(6,2) + C(6,3) + C(6,4) = 50 lists, 60 games each on average. 8 is about one deviation.
        self.assertEqual(len(answers), 50)
        self.assertTrue(all(10 < count < 125 for count in answers.values()))

    def test_both_sides_of_every_pattern_agree(self):
        for name, pattern in oracle.PATTERNS.items():
            with self.subTest(name):
                _, _, (initiator, responder) = oracle._session(name)
                for number in range(len(pattern["messages"])):
                    sides = (initiator, responder) if number % 2 == 0 else (responder, initiator)
                    self.assertEqual(sides[1].read(sides[0].write(b"hello")), b"hello")
                self.assertEqual((initiator.split(), initiator.hash), (responder.split(), responder.hash))

    def test_the_primitives_match_the_published_values(self):
        # RFC 7748, section 6.1.
        alice, bob, shared = map(bytes.fromhex, (
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"))
        self.assertEqual(oracle.x25519(alice, oracle.public_of(bob)), shared)
        self.assertEqual(oracle.x25519(bob, oracle.public_of(alice)), shared)
        # RFC 5869, test case 3: no salt and no info, 42 bytes from two blocks.
        first, second = oracle.hkdf(b"", b"\x0b" * 22, 2)
        self.assertEqual((first + second)[:42].hex(), "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")
        record = oracle.seal(bytes(32), 0, b"hash", b"text" * 20)
        self.assertEqual(oracle.unseal(bytes(32), 0, b"hash", record), b"text" * 20)
        for wrong in ((b"\1" * 32, 0, b"hash"), (bytes(32), 1, b"hash"), (bytes(32), 0, b"Hash")):
            with self.assertRaises(oracle.BadTag):
                oracle.unseal(*wrong, record)


if __name__ == "__main__":
    unittest.main()
