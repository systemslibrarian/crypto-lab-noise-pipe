"""The frame of a "predict" game: show the public facts, take one prediction for each case,
then run the lab and compare. The same rules as on the page. You do not need to read this file.
"""

import secrets
from collections import namedtuple

INFO_LIMIT = 8

Outcome = namedtuple("Outcome", "answer why")
Round = namedtuple("Round", "info names run")
Result = namedtuple("Result", "won title detail")


class Rules:
    """What one prediction is, and how it is compared with what happened."""

    def __init__(self, noun, shape, read, agrees, say):
        self.noun, self.shape, self.read, self.agrees, self.say = noun, shape, read, agrees, say


def yes_or_no(noun, shape, yes, no):
    """Rules for one True or False for each case."""

    def read(item, place):
        if not isinstance(item, bool):
            raise TypeError(f"Item {place} of your list is not True or False. {shape}")
        return item

    return Rules(noun, shape, read, lambda prediction, answer: prediction == answer,
                 lambda prediction: yes if prediction else no)


def judge(rules, names, predictions, outcomes):
    """Compare every prediction with what happened. One wrong prediction loses the game."""
    if not len(names) == len(predictions) == len(outcomes):
        raise RuntimeError("The lab did not report one outcome for each case. Run again.")
    right = [rules.agrees(prediction, outcome.answer) for prediction, outcome in zip(predictions, outcomes)]
    total = len(names)
    if all(right):
        return Result(True, f"All {total} predictions are right",
                      f"The lab ran every case and agreed with your program. For example, {names[-1]}: {outcomes[-1].why}")
    first = right.index(False)
    return Result(False, f"The prediction for {names[first]} was wrong",
                  f"Your program predicted {rules.say(predictions[first])}. {outcomes[first].why} "
                  f"{sum(right)} of {total} predictions were right.")


class Game:
    """One fresh game. Your program receives this object as `scenario`."""

    def __init__(self, rules, dealt):
        self._rules, self._round, self._calls = rules, dealt, 0

    def info(self, *arguments):
        """The public facts of this game."""
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to its public helper oracles.")
        # As on the page: no argument, None and an empty list all count as "nothing".
        if arguments and not (len(arguments) == 1 and (arguments[0] is None or arguments[0] in ([], ()))):
            raise TypeError("Call scenario.info() with nothing between the parentheses.")
        return self._round.info

    def finish(self, answer):
        count, rules = len(self._round.names), self._rules
        if not isinstance(answer, (list, tuple)):
            raise TypeError(f"predict(scenario) must return a list of {count} predictions, one for each {rules.noun}: {rules.shape}")
        if len(answer) != count:
            raise ValueError(f"predict(scenario) must return exactly {count} predictions, one for each {rules.noun}, "
                             f"but the list has {len(answer)}.")
        predictions = [rules.read(item, place) for place, item in enumerate(answer)]
        # Only now, with the predictions handed in, does the lab run.
        return judge(rules, self._round.names, predictions, self._round.run())


def draw_answers(count, least):
    """Every list with at least `least` True and at least `least` False is equally likely."""
    while True:
        answers = [secrets.randbelow(2) == 1 for _ in range(count)]
        if least <= sum(answers) <= count - least:
            return answers


def shuffled(items):
    left = list(items)
    return [left.pop(secrets.randbelow(len(left))) for _ in range(len(left))]
