"""Checks of the game's frame that are the same in every kit with a "predict" game."""

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import scenario  # noqa: E402


class FrameChecks:
    """Mixed into a TestCase. The lab sets EXERCISE, SOLUTION, STARTER, CONTROL and WRONG_ITEMS."""

    EXERCISE = SOLUTION = STARTER = ""
    CONTROL = ("", "")  # one replacement in the solution that makes it careless
    WRONG_ITEMS = ()

    def program(self, before="", after=""):
        """The worked solution as a program, with one place changed when asked."""
        source = (ROOT / "solutions" / self.SOLUTION).read_text(encoding="utf-8")
        if before:
            self.assertEqual(source.count(before), 1, before)
            source = source.replace(before, after)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / self.SOLUTION
            path.write_text(source, encoding="utf-8")
            return run_game.load_program(path)()

    def right_answers(self, game):
        return self.program()(run_game.open_oracle(game)[0])

    def test_the_solution_wins_fresh_games_and_the_careless_one_never_does(self):
        solution, careless = self.program(), self.program(*self.CONTROL)
        for _ in range(20):
            self.assertTrue(run_game.play(solution, self.EXERCISE).won)
            result = run_game.play(careless, self.EXERCISE)
            self.assertFalse(result.won)
            self.assertRegex(result.title, r"^The prediction for .+ was wrong$")
            self.assertRegex(result.detail, r"^Your program predicted .+\. .+ \d+ of \d+ predictions were right\.$")

    def test_one_wrong_prediction_loses_and_is_named(self):
        first = oracle.create_game(self.EXERCISE)
        names, info = first._round.names, first.info()
        right = self.right_answers(first)
        for place in range(len(names)):
            answer = list(right)
            answer[place] = self.wrong(answer[place])
            result = first.finish(answer)
            self.assertEqual((result.won, result.title), (False, f"The prediction for {names[place]} was wrong"))
            self.assertIn(f"{len(names) - 1} of {len(names)} predictions were right.", result.detail)
        self.assertTrue(first.finish(right).won)
        self.assertEqual(first.info(), info)

    def wrong(self, answer):
        return not answer

    def test_wrong_answers_arguments_and_extra_calls_stop_the_game(self):
        right = self.right_answers(oracle.create_game(self.EXERCISE))
        count = len(right)

        def finish(answer):
            return oracle.create_game(self.EXERCISE).finish(answer)

        for wrong in (None, True, 1, "yes", bytes(count), {"a": True}):
            with self.assertRaisesRegex(TypeError, f"must return a list of {count} predictions"):
                finish(wrong)
        for wrong in ([], right[1:], [*right, right[0]]):
            with self.assertRaisesRegex(ValueError, f"exactly {count} predictions, one for each .+, but the list has {len(wrong)}"):
                finish(wrong)
        for wrong in self.WRONG_ITEMS:
            with self.assertRaisesRegex((TypeError, ValueError), "Item 1 of your list"):
                finish([right[0], wrong, *right[2:]])
        for wrong in ((1,), ("p",), ([1],), (None, None)):
            with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
                oracle.create_game(self.EXERCISE).info(*wrong)
        game = oracle.create_game(self.EXERCISE)
        for number in range(scenario.INFO_LIMIT):
            game.info(*([None], [[]], [])[number % 3])
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            game.info()

    def test_the_command_line_counts_the_wins(self):
        for folder, name, line in (("solutions", self.SOLUTION, "2/2 wins"), ("starters", self.STARTER, "0/2 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / name), "--exercise", self.EXERCISE, "--trials", "2"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(f"{self.EXERCISE}: {line}", done.stdout)
