import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import {
  INFO_LIMIT,
  createScenarioGame,
  drawAnswers,
  explainPredictions,
  judgePredictions,
  listsOfAnswers,
  randomBelow,
  shuffled,
  yesOrNo,
  type ScenarioRound,
} from './scenario-game';

const rules = yesOrNo({ exercise: 'test', noun: 'door', shape: 'True if it opens, False if not.', yes: 'that it opens', no: 'that it stays shut' });
const TRUTH = [true, false, false];
const outcomes = TRUTH.map((answer, place) => ({ answer, why: `Door ${place + 1} ${answer ? 'opened' : 'stayed shut'}.` }));
const names = ['door 1', 'door 2', 'door 3'];

function game(onRun: () => void = () => {}): StudentGame<boolean[]> {
  const round: ScenarioRound<boolean> = { info: { doors: 3 }, names, run: () => { onRun(); return outcomes; } };
  return createScenarioGame(rules, round);
}
const finish = async (raw: unknown) => { const one = game(); return one.finish(one.parseResult(raw)); };

describe('The frame of a predict game', () => {
  it('is won only when every prediction is right', async () => {
    for (let mask = 0; mask < 8; mask += 1) {
      const answer = [0, 1, 2].map((bit) => Math.floor(mask / 2 ** bit) % 2 === 1);
      const right = answer.filter((one, place) => one === TRUTH[place]).length;
      const outcome = await finish(answer);
      expect(outcome.won, JSON.stringify(answer)).toBe(right === 3);
      expect((outcome.record as { right_predictions: number }).right_predictions).toBe(right);
    }
  });

  it('names the first wrong prediction and says what happened', async () => {
    expect(await finish([true, true, true])).toMatchObject({
      won: false,
      title: 'The prediction for door 2 was wrong',
      detail: 'Your program predicted that it opens. Door 2 stayed shut. 1 of 3 predictions were right.',
    });
    expect((await finish([false, false, false])).detail).toBe('Your program predicted that it stays shut. Door 1 opened. 2 of 3 predictions were right.');
    expect(explainPredictions(rules, judgePredictions(rules, names, TRUTH, outcomes))).toEqual({
      title: 'All 3 predictions are right',
      detail: 'The lab ran every case and agreed with your program. For example, door 3: Door 3 stayed shut.',
    });
  });

  it('runs the lab only after the predictions are in', async () => {
    let runs = 0;
    const one = game(() => { runs += 1; });
    expect(await one.oracles.info!(null)).toEqual({ doors: 3 });
    const answer = one.parseResult(TRUTH);
    expect(runs).toBe(0);
    expect((await one.finish(answer)).won).toBe(true);
    expect(runs).toBe(1);
  });

  it('stops the game on a wrong type, a wrong length, an argument or too many calls', async () => {
    for (const wrong of [undefined, null, true, 1, 'yes', { a: true }, new Uint8Array(3)]) {
      expect(() => game().parseResult(wrong)).toThrow('must return a list of 3 predictions, one for each door: True if it opens, False if not.');
    }
    for (const wrong of [[], [true], [true, false, false, true]]) {
      expect(() => game().parseResult(wrong)).toThrow(`exactly 3 predictions, one for each door, but the list has ${wrong.length}.`);
    }
    for (const wrong of [0, 1, 'True', null, [true]]) {
      expect(() => game().parseResult([true, wrong, false])).toThrow('Item 1 of your list is not True or False.');
    }
    await expect(game().oracles.info!(['x'])).rejects.toThrow('nothing between the parentheses');
    const one = game();
    for (let call = 0; call < INFO_LIMIT; call += 1) await one.oracles.info!([null, undefined, []][call % 3]);
    await expect(one.oracles.info!(null)).rejects.toThrow('at most 8 calls');
  });

  it('refuses to judge when the lab reports too few outcomes', () => {
    expect(() => judgePredictions(rules, names, TRUTH, outcomes.slice(1))).toThrow('did not report one outcome for each case');
  });

  it('draws every allowed list of answers equally often', () => {
    expect(listsOfAnswers(6, 2)).toBe(50);
    expect(listsOfAnswers(4, 1)).toBe(14);
    const seen = new Map<string, number>();
    for (let draw = 0; draw < 14_000; draw += 1) {
      const answers = drawAnswers(4, 1);
      seen.set(answers.join(), (seen.get(answers.join()) ?? 0) + 1);
    }
    expect(seen.size).toBe(14);
    // 1000 each on average, and one standard deviation is about 30.
    for (const count of seen.values()) expect(Math.abs(count - 1000)).toBeLessThan(220);
    expect(new Set(Array.from({ length: 2000 }, () => randomBelow(7))).size).toBe(7);
    expect([...shuffled([1, 2, 3, 4])].sort()).toEqual([1, 2, 3, 4]);
    expect(() => randomBelow(0)).toThrow(RangeError);
  });
});
