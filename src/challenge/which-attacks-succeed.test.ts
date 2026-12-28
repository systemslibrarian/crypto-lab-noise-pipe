import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/attacks.json';
import { createNoiseAttackGame, drawCases, patternFacts, readAttack, runCases, secretsOf, type Case } from './which-attacks-succeed';

/** Attacks with answers worked out by hand from the token lists. The Python kit reproduces the same file. */
const byHand = fixture.scenarios.map(({ why, cases }) => ({
  why,
  cases: cases.map(({ succeeds: _succeeds, because: _because, ...one }) => one as Case),
  answers: cases.map((one) => one.succeeds),
}));

type Info = { cases: Case[]; patterns: Record<string, { known_before: string[]; messages: string[][] }> };
/** A student's program, written again here. It reads only what the game hands out. */
const judge = ({ cases, patterns }: Info, needsEveryValue = true): boolean[] =>
  cases.map(({ pattern, attack, target, stolen }) => {
    const { messages } = patterns[pattern]!;
    const tokens = messages.slice(0, target === 'transport' ? 9 : Number(target.slice(8))).flat();
    if (attack === 'replay') return target === 'message_1';
    if (attack === 'static_key_swap') return !tokens.includes('psk') || stolen.includes('psk');
    const side = { e: 'ephemeral', s: 'static' } as Record<string, string>;
    const known = tokens
      .filter((token) => token.length > 1)
      .map((token) => {
        const keys = token === 'psk' ? ['psk'] : [`initiator_${side[token[0]!]}`, `responder_${side[token[1]!]}`];
        return stolen.some((key) => keys.includes(key));
      });
    return needsEveryValue ? known.every(Boolean) : known.length === 0 || known.some(Boolean);
  });

describe('Which attacks succeed Challenge', () => {
  it('reproduces every attack that was worked out by hand, with real handshakes', async () => {
    expect(byHand).toHaveLength(4);
    for (const { why, cases, answers } of byHand) {
      expect((await runCases(cases)).map((one) => one.answer), why).toEqual(answers);
      expect(judge({ cases, patterns: patternFacts(cases) }), why).toEqual(answers);
      expect(cases.map((one) => readAttack(one).right), why).toEqual(answers);
    }
  });

  it('gives the program the attacks and the token lists, and nothing about the outcome', async () => {
    const [xk] = [{ case: 'A1', pattern: 'XK', attack: 'replay', target: 'message_3', stolen: [] } satisfies Case];
    expect(await createNoiseAttackGame([xk]).oracles.info!(null)).toEqual({
      cases: [xk],
      patterns: { XK: { known_before: ['responder_static'], messages: [['e', 'es'], ['e', 'ee'], ['s', 'se']] } },
    });
    expect(secretsOf('IKpsk2')).toEqual(['initiator_static', 'responder_static', 'initiator_ephemeral', 'responder_ephemeral', 'psk']);
    expect(secretsOf('NN')).toEqual(['initiator_ephemeral', 'responder_ephemeral']);
  });

  it('is won in fresh games by asking for every value, and never by asking for one', async () => {
    for (let trial = 0; trial < 5; trial += 1) {
      const cases = drawCases();
      const game = createNoiseAttackGame(cases);
      const info = (await game.oracles.info!(null)) as unknown as Info;
      expect(await game.finish(game.parseResult(judge(info)))).toMatchObject({ won: true, title: 'All 6 predictions are right' });
      const careless = createNoiseAttackGame(cases);
      const lost = await careless.finish(careless.parseResult(judge(info, false)));
      expect(lost.won).toBe(false);
      expect(lost.detail).toMatch(/^Your program predicted that it succeeds\. The attacker could not open .+ of .+\. It could not compute \w+/);
    }
  }, 30_000);

  it('draws all 50 lists of answers, and all three careless rules fail every time', () => {
    const lists = new Set<string>();
    for (let draw = 0; draw < 1500; draw += 1) {
      const cases = drawCases();
      const readings = cases.map(readAttack);
      const right = readings.map((one) => one.right);
      expect(judge({ cases, patterns: patternFacts(cases) })).toEqual(right);
      const succeed = right.filter(Boolean).length;
      expect(succeed >= 2 && succeed <= 4).toBe(true);
      for (const reader of Object.keys(readings[0]!.careless)) expect(readings.map((one) => one.careless[reader]), reader).not.toEqual(right);
      lists.add(right.join());
    }
    // Some list is missing after 1,500 draws with a chance of about 1 in 280,000 million.
    expect(lists.size).toBe(50);
  }, 30_000);

  it('says which value decided', async () => {
    const case_ = (one: Omit<Case, 'case'>): Case => ({ case: 'A1', ...one });
    const whys = (await runCases([
      case_({ pattern: 'KK', attack: 'compromise', target: 'transport', stolen: ['initiator_static'] }),
      case_({ pattern: 'NN', attack: 'compromise', target: 'message_1', stolen: ['initiator_ephemeral'] }),
      case_({ pattern: 'IKpsk2', attack: 'static_key_swap', target: 'transport', stolen: [] }),
      case_({ pattern: 'XX', attack: 'replay', target: 'message_3', stolen: [] }),
    ])).map((one) => one.why);
    expect(whys).toEqual([
      'The attacker could not open the transport record of KK. It could not compute es and ee.',
      'The payload of message 1 of NN was sent before any shared secret existed, so it was in the clear.',
      'The IKpsk2 handshake stopped at message 2, because the attacker did not have the pre-shared key.',
      'The responder refused the recorded message 3 of XX. It was sealed for an older ephemeral key of the responder.',
    ]);
  });
});
