/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/which-attacks-succeed.ts';
export const testFile = 'src/challenge';

const frame = 'src/challenge/scenario-game.ts';
const byHand = "reproduces every attack that was worked out by hand, with real handshakes";

export const mutations = [
  // The win and lose check.
  { name: 'a game with a wrong prediction is won', owner: 'is won only when every prediction is right', file: frame,
    before: 'won: right === cases.length',
    after: 'won: right >= cases.length - 1' },
  { name: 'a wrong prediction counts as right', owner: "is won only when every prediction is right", file: frame,
    before: "prediction === answer,",
    after: "prediction !== answer," },
  // The lab's own outcome.
  { name: "the attacker always has the pre-shared key", owner: byHand,
    before: "stolen.includes('psk') ? s.psk : random32()",
    after: "stolen.includes('psk') || true ? s.psk : random32()" },
  { name: "an old message 3 is not sent again", owner: byHand,
    before: "if (target === 'message_3') {",
    after: "if (target === 'message_2') {" },
  { name: "the attacker uses only the first key of a pair", owner: byHand,
    before: "mine.get(a) ?? mine.get(b)",
    after: "mine.get(a)" },
];
