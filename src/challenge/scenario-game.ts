/**
 * The frame of a "predict" Challenge: draw cases, show their public facts, take one prediction for
 * each case, and only then run the lab itself and compare.
 *
 * This file knows nothing about the lab. The lab's own cases, and the code that runs them, are in
 * the file next to this one. No outcome is computed before the predictions are in, so there is
 * nothing for a program to find out early.
 */
import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

/** `scenario.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;

/** What really happened in one case, as the lab's own code reported it. */
export interface Outcome<A> {
  readonly answer: A;
  /** One plain sentence: what the run showed, and why. */
  readonly why: string;
  /** Facts of the run for the downloaded record. */
  readonly evidence?: WireValue;
}

export interface ScenarioRound<A> {
  /** The public facts, exactly as `scenario.info()` returns them. */
  readonly info: { readonly [key: string]: WireValue };
  /** A short name for each case, in the order of the predictions, such as "record R3". */
  readonly names: readonly string[];
  /** Run the lab. Called once, after the predictions have been handed in. */
  readonly run: () => Promise<readonly Outcome<A>[]> | readonly Outcome<A>[];
}

export interface ScenarioRules<A> {
  /** Put in the record, for example "who-can-read". */
  readonly exercise: string;
  /** What one prediction is about, such as "record". */
  readonly noun: string;
  /** Says what the list must hold, for example "True if ..., False if ...". */
  readonly shape: string;
  /** Turn one returned item into a prediction, or throw an error in plain words. */
  readonly read: (item: unknown, place: number) => A;
  readonly agrees: (prediction: A, answer: A) => boolean;
  /** Say a prediction in words, to follow "Your program predicted". */
  readonly say: (prediction: A) => string;
  readonly toWire: (value: A) => WireValue;
}

export interface JudgedCase<A> extends Outcome<A> {
  readonly name: string;
  readonly prediction: A;
  readonly right: boolean;
}

export interface Judged<A> {
  readonly cases: readonly JudgedCase<A>[];
  readonly right: number;
  readonly won: boolean;
}

/** Compare every prediction with what the lab reported. One wrong prediction loses the game. */
export function judgePredictions<A>(
  rules: ScenarioRules<A>,
  names: readonly string[],
  predictions: readonly A[],
  outcomes: readonly Outcome<A>[],
): Judged<A> {
  if (outcomes.length !== names.length || predictions.length !== names.length) {
    throw new Error('The lab did not report one outcome for each case. Run again.');
  }
  const cases = names.map((name, place): JudgedCase<A> => {
    const outcome = outcomes[place]!;
    const prediction = predictions[place]!;
    return { ...outcome, name, prediction, right: rules.agrees(prediction, outcome.answer) };
  });
  const right = cases.filter((one) => one.right).length;
  return { cases, right, won: right === cases.length };
}

/** Name the first wrong prediction and say what the lab showed. */
export function explainPredictions<A>(rules: ScenarioRules<A>, judged: Judged<A>): { readonly title: string; readonly detail: string } {
  const total = judged.cases.length;
  const wrong = judged.cases.find((one) => !one.right);
  if (!wrong) {
    const last = judged.cases[total - 1]!;
    return {
      title: `All ${total} predictions are right`,
      detail: `The lab ran every case and agreed with your program. For example, ${last.name}: ${last.why}`,
    };
  }
  return {
    title: `The prediction for ${wrong.name} was wrong`,
    detail: `Your program predicted ${rules.say(wrong.prediction)}. ${wrong.why} ${judged.right} of ${total} predictions were right.`,
  };
}

export function readPredictions<A>(rules: ScenarioRules<A>, count: number, raw: unknown): A[] {
  if (!Array.isArray(raw)) {
    throw new Error(`predict(scenario) must return a list of ${count} predictions, one for each ${rules.noun}: ${rules.shape}`);
  }
  if (raw.length !== count) {
    throw new Error(`predict(scenario) must return exactly ${count} predictions, one for each ${rules.noun}, but the list has ${raw.length}.`);
  }
  return raw.map((item: unknown, place) => rules.read(item, place));
}

/** One game for the browser Challenge. */
export function createScenarioGame<A>(rules: ScenarioRules<A>, round: ScenarioRound<A>): StudentGame<A[]> {
  return createBudgetedGame<A[]>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call scenario.info() with nothing between the parentheses.');
          return round.info;
        },
      },
    },
    parseResult: (raw) => readPredictions(rules, round.names.length, raw),
    async judge(predictions: A[]): Promise<KitJudgement> {
      const judged = judgePredictions(rules, round.names, predictions, await round.run());
      return {
        won: judged.won,
        ...explainPredictions(rules, judged),
        record: {
          exercise: rules.exercise,
          right_predictions: judged.right,
          cases: judged.cases.map((one) => ({
            case: one.name,
            your_prediction: rules.toWire(one.prediction),
            what_happened: rules.toWire(one.answer),
            right: one.right,
            why: one.why,
            ...(one.evidence === undefined ? {} : { evidence: one.evidence }),
          })),
        },
      };
    },
  });
}

/** Rules for the most common shape: one True or False for each case. */
export function yesOrNo(options: {
  readonly exercise: string;
  readonly noun: string;
  readonly shape: string;
  readonly yes: string;
  readonly no: string;
}): ScenarioRules<boolean> {
  return {
    exercise: options.exercise,
    noun: options.noun,
    shape: options.shape,
    read(item, place) {
      if (typeof item !== 'boolean') throw new Error(`Item ${place} of your list is not True or False. ${options.shape}`);
      return item;
    },
    agrees: (prediction, answer) => prediction === answer,
    say: (prediction) => (prediction ? options.yes : options.no),
    toWire: (value) => value,
  };
}

/* ---------- Fresh random choices, from the browser's cryptographic source ---------- */

let words = new Uint32Array(0);
let used = 0;

/** One random 32-bit number. They are fetched 256 at a time, because a draw needs many small choices. */
function randomWord(): number {
  if (used === words.length) {
    words = globalThis.crypto.getRandomValues(new Uint32Array(256));
    used = 0;
  }
  used += 1;
  return words[used - 1]!;
}

/** A uniform whole number from 0 to limit - 1. */
export function randomBelow(limit: number): number {
  if (!Number.isInteger(limit) || limit < 1 || limit > 2 ** 32) throw new RangeError('randomBelow needs a whole number from 1 to 2^32.');
  const end = 2 ** 32 - (2 ** 32 % limit);
  for (;;) {
    const word = randomWord();
    if (word < end) return word % limit;
  }
}

export const pick = <T>(items: readonly T[]): T => items[randomBelow(items.length)]!;

export function shuffled<T>(items: readonly T[]): T[] {
  const left = [...items];
  return items.map(() => left.splice(randomBelow(left.length), 1)[0]!);
}

/**
 * Draw the answers first: every list of `count` answers with at least `least` True and at least
 * `least` False is equally likely. A program that ignores the scenario can then do no better than
 * one game in `listsOfAnswers(count, least)`.
 */
export function drawAnswers(count: number, least: number): boolean[] {
  for (;;) {
    const answers = Array.from({ length: count }, () => randomBelow(2) === 1);
    const yes = answers.filter(Boolean).length;
    if (yes >= least && count - yes >= least) return answers;
  }
}

export function listsOfAnswers(count: number, least: number): number {
  let total = 0;
  for (let mask = 0; mask < 2 ** count; mask += 1) {
    let yes = 0;
    for (let bit = 0; bit < count; bit += 1) yes += Math.floor(mask / 2 ** bit) % 2;
    if (yes >= least && count - yes >= least) total += 1;
  }
  return total;
}
