/**
 * Challenge game: which attacks on a Noise handshake succeed?
 *
 * Six attacks, each on a named pattern: a swapped static key, a replayed message, or secrets that
 * were stolen after the session. The student predicts the outcome from the tokens of the pattern.
 * Then the lab plays every session with its own handshake code and really runs the attack.
 */
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import { dh, generateKeyPair, EMPTY, DHLEN, type KeyPair } from '../crypto';
import { HandshakeState, SymmetricState, type CipherState } from '../noise';
import { PATTERNS, type HandshakePattern, type Token } from '../patterns';
import { createScenarioGame, drawAnswers, pick, randomBelow, shuffled, yesOrNo, type Outcome } from './scenario-game';

const NAMES = ['A1', 'A2', 'A3', 'A4', 'A5', 'A6'] as const;
/** At least this many attacks succeed, and at least this many fail. */
const LEAST = 2;

const SECRETS = ['initiator_static', 'responder_static', 'initiator_ephemeral', 'responder_ephemeral', 'psk'] as const;
type Secret = (typeof SECRETS)[number];
type PatternName = string;
export type Target = 'message_1' | 'message_2' | 'message_3' | 'transport';
export type Attack = {
  pattern: PatternName;
  attack: 'static_key_swap' | 'replay' | 'compromise';
  target: Target;
  stolen: Secret[];
};
export type Case = { case: string } & Attack;

export const rules = yesOrNo({
  exercise: 'which-attacks-succeed',
  noun: 'attack',
  shape: 'True if the attack succeeds, False if not.',
  yes: 'that it succeeds',
  no: 'that it fails',
});

/* ---------- The answers on paper ---------- */

/** The two private keys behind each Diffie-Hellman token. Either one is enough to compute it. */
const DH_KEYS: Partial<Record<Token, readonly [Secret, Secret]>> = {
  ee: ['initiator_ephemeral', 'responder_ephemeral'],
  es: ['initiator_ephemeral', 'responder_static'],
  se: ['initiator_static', 'responder_ephemeral'],
  ss: ['initiator_static', 'responder_static'],
};
const messagesOf = (name: PatternName): readonly (readonly Token[])[] => PATTERNS[name]!.pattern.messages.map((one) => one.tokens);
const isSecret = (token: Token): boolean => token !== 'e' && token !== 's';

/** The secrets that exist in one session of this pattern. */
export function secretsOf(name: PatternName): Secret[] {
  const tokens = messagesOf(name).flat();
  const used = new Set<Secret>(tokens.flatMap((token) => (token === 'psk' ? ['psk' as const] : [...(DH_KEYS[token] ?? [])])));
  return SECRETS.filter((one) => used.has(one));
}
/** The secret tokens that are in the key when this target is sealed. */
function tokensUntil({ pattern, target }: Attack): Token[] {
  const messages = messagesOf(pattern);
  return messages.slice(0, target === 'transport' ? messages.length : Number(target.at(-1))).flat().filter(isSecret);
}
const canCompute = (token: Token, stolen: readonly Secret[]): boolean =>
  token === 'psk' ? stolen.includes('psk') : DH_KEYS[token]!.some((key) => stolen.includes(key));

export interface Reading { readonly right: boolean; readonly careless: Readonly<Record<string, boolean>> }
export function readAttack(one: Attack): Reading {
  const same = (right: boolean): Reading => ({ right, careless: { oneValueIsEnough: right, aLaterTheftNeverHelps: right, onlyTheLastMessageCounts: right } });
  if (one.attack === 'static_key_swap') return same(!secretsOf(one.pattern).includes('psk') || one.stolen.includes('psk'));
  if (one.attack === 'replay') return same(one.target === 'message_1');
  const known = (tokens: readonly Token[]) => tokens.map((token) => canCompute(token, one.stolen));
  const needed = known(tokensUntil(one));
  const messages = messagesOf(one.pattern);
  const last = messages[(one.target === 'transport' ? messages.length : Number(one.target.at(-1))) - 1]!;
  return {
    right: needed.every(Boolean),
    careless: {
      oneValueIsEnough: needed.length === 0 || needed.some(Boolean),
      aLaterTheftNeverHelps: needed.length === 0,
      onlyTheLastMessageCounts: known(last.filter(isSecret)).every(Boolean),
    },
  };
}

/* ---------- Drawing a scenario ---------- */

function randomAttack(attack: Attack['attack']): Attack {
  if (attack === 'static_key_swap') {
    const pattern = randomBelow(2) === 0 ? 'IKpsk2' : pick(['NK', 'KK', 'XK', 'IK']);
    return { pattern, attack, target: 'transport', stolen: pattern === 'IKpsk2' && randomBelow(2) === 0 ? ['psk'] : [] };
  }
  const names = Object.keys(PATTERNS);
  if (attack === 'replay') {
    const target = pick(['message_1', 'message_3'] as const);
    return { pattern: pick(names.filter((name) => target === 'message_1' || messagesOf(name).length === 3)), attack, target, stolen: [] };
  }
  const pattern = pick(names);
  const secrets = secretsOf(pattern);
  const stolen = shuffled(secrets).slice(0, 1 + randomBelow(Math.min(3, secrets.length)));
  const targets = [...messagesOf(pattern).map((_, place) => `message_${place + 1}` as Target), 'transport' as const];
  return { pattern, attack, target: pick(targets), stolen: secrets.filter((one) => stolen.includes(one)) };
}

/** Draw the answers first, then six attacks that have them and that catch every careless reader. */
export function drawCases(): Case[] {
  const answers = drawAnswers(NAMES.length, LEAST);
  const wanted = answers.filter(Boolean).length;
  for (;;) {
    const extra = pick(['static_key_swap', 'replay', 'compromise'] as const);
    const found = (['static_key_swap', 'replay', 'compromise', 'compromise', 'compromise', extra] as const).map(randomAttack);
    const readings = found.map(readAttack);
    if (readings.filter((one) => one.right).length !== wanted) continue;
    if (!Object.keys(readings[0]!.careless).every((reader) => readings.some((one) => one.careless[reader] !== one.right))) continue;
    if (found.filter((one) => one.attack === 'compromise' && tokensUntil(one).length === 0).length > 1) continue;
    if (new Set(found.map((one) => `${one.pattern} ${one.attack} ${one.target}`)).size < found.length) continue;
    const yes = shuffled(found.filter((_, place) => readings[place]!.right));
    const no = shuffled(found.filter((_, place) => !readings[place]!.right));
    return NAMES.map((name, place) => ({ case: name, ...(answers[place] ? yes : no).pop()! }));
  }
}

/** The token lists of the patterns in this game, as the program receives them. */
export function patternFacts(cases: readonly Case[]) {
  return Object.fromEntries(
    [...new Set(cases.map((one) => one.pattern))].map((name) => {
      const { preMessages } = PATTERNS[name]!.pattern;
      return [name, {
        known_before: preMessages.map((one) => (one.direction === '->' ? 'initiator_static' : 'responder_static')),
        messages: messagesOf(name).map((tokens) => [...tokens]),
      }];
    }),
  );
}

/* ---------- Running one attack ---------- */

const RECORD = new TextEncoder().encode('noise-pipe transport record');
const random32 = (): Uint8Array => crypto.getRandomValues(new Uint8Array(32));
const same = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((byte, i) => byte === b[i]);
const knows = (pattern: HandshakePattern, side: '->' | '<-'): boolean => pattern.preMessages.some((m) => m.direction === side && m.tokens.includes('s'));

interface Session { pattern: HandshakePattern; keys: Record<Exclude<Secret, 'psk'>, KeyPair>; psk: Uint8Array | null }
function newSession(name: PatternName): Session {
  const { pattern } = PATTERNS[name]!;
  return {
    pattern,
    keys: { initiator_static: generateKeyPair(), responder_static: generateKeyPair(), initiator_ephemeral: generateKeyPair(), responder_ephemeral: generateKeyPair() },
    psk: pattern.messages.some((m) => m.tokens.includes('psk')) ? random32() : null,
  };
}

/** One side of the lab's own handshake. `trusted` is the static key of the other side that this side was given beforehand. */
async function party(s: Session, initiator: boolean, own: KeyPair, trusted: Uint8Array, psk = s.psk, ephemeral?: KeyPair): Promise<HandshakeState> {
  const state = new HandshakeState();
  await state.initialize(s.pattern, initiator, EMPTY, own, null, knows(s.pattern, initiator ? '<-' : '->') ? trusted : null, null, psk);
  if (ephemeral) state.setFixedEphemerals(ephemeral);
  return state;
}

/** Play the handshake through. Returns the messages on the wire and the transport ciphers of both sides. */
async function play(s: Session, i: HandshakeState, r: HandshakeState, payload: (n: number) => Uint8Array = () => EMPTY) {
  const wire: Uint8Array[] = [];
  let ciphers: [CipherState, CipherState][] = [];
  for (const [n, m] of s.pattern.messages.entries()) {
    const [from, to] = m.direction === '->' ? [i, r] : [r, i];
    const sent = await from.writeMessage(payload(n));
    const got = await to.readMessage(sent.messageBuffer!);
    wire.push(sent.messageBuffer!);
    if (sent.done) ciphers = m.direction === '->' ? [sent.cipherStates!, got.cipherStates!] : [got.cipherStates!, sent.cipherStates!];
  }
  return { wire, initiator: ciphers[0]![0], responder: ciphers[1]![0] };
}

/** The attacker answers as the responder. The initiator was given the attacker's static key. */
async function swap(name: PatternName, stolen: readonly Secret[]): Promise<boolean> {
  const s = newSession(name), attacker = generateKeyPair();
  const psk = s.psk && (stolen.includes('psk') ? s.psk : random32());
  const i = await party(s, true, s.keys.initiator_static, attacker.publicKey);
  const a = await party(s, false, attacker, s.keys.initiator_static.publicKey, psk);
  try {
    const { initiator, responder } = await play(s, i, a);
    return same(await responder.decryptWithAd(EMPTY, await initiator.encryptWithAd(EMPTY, RECORD)), RECORD);
  } catch { return false; } // AES-GCM refused a message
}

/** Recorded messages of the initiator go to the responder again, in a new session. */
async function replayOld(name: PatternName, target: Target): Promise<boolean> {
  const s = newSession(name), { initiator_static: si, responder_static: sr } = s.keys;
  const { wire } = await play(s, await party(s, true, si, sr.publicKey), await party(s, false, sr, si.publicKey));
  const fresh = await party(s, false, sr, si.publicKey);
  try {
    await fresh.readMessage(wire[0]!);
    if (target === 'message_3') { await fresh.writeMessage(); await fresh.readMessage(wire[2]!); }
    return true;
  } catch { return false; }
}

/** The attacker recorded a whole session. Now it gets the stolen secrets and tries to read the target. */
async function compromise(name: PatternName, target: Target, stolen: readonly Secret[]): Promise<boolean> {
  const s = newSession(name), k = s.keys;
  const texts = s.pattern.messages.map((_, n) => new TextEncoder().encode(`payload of message ${n + 1}`));
  const run = await play(s, await party(s, true, k.initiator_static, k.responder_static.publicKey, s.psk, k.initiator_ephemeral),
    await party(s, false, k.responder_static, k.initiator_static.publicKey, s.psk, k.responder_ephemeral), (n) => texts[n]!);
  const record = await run.initiator.encryptWithAd(EMPTY, RECORD);

  // The attacker: all messages, the public keys that were known beforehand, and the stolen secrets.
  const mine = new Map<Secret, KeyPair>(stolen.filter((one) => one !== 'psk').map((one) => [one, k[one as Exclude<Secret, 'psk'>]]));
  const seen = new Map<Secret, Uint8Array>([...mine].map(([one, pair]) => [one, pair.publicKey]));
  const state = new SymmetricState();
  await state.initializeSymmetric(`Noise_${s.pattern.name}_25519_AESGCM_SHA256`);
  await state.mixHash(EMPTY);
  for (const pre of s.pattern.preMessages) {
    const who: Secret = pre.direction === '->' ? 'initiator_static' : 'responder_static';
    seen.set(who, k[who as 'initiator_static'].publicKey);
    await state.mixHash(seen.get(who)!);
  }
  try {
    for (const [n, m] of s.pattern.messages.entries()) {
      const sender = m.direction === '->' ? 'initiator' : 'responder';
      let rest = run.wire[n]!;
      const take = (length: number): Uint8Array => { const part = rest.slice(0, length); rest = rest.slice(length); return part; };
      for (const token of m.tokens) {
        if (token === 'e') {
          const e = take(DHLEN);
          seen.set(`${sender}_ephemeral`, e);
          await state.mixHash(e);
          if (s.psk) await state.mixKey(e);
        } else if (token === 's') seen.set(`${sender}_static`, await state.decryptAndHash(take(state.cipher.hasKey() ? DHLEN + 16 : DHLEN)));
        else if (token === 'psk') await state.mixKeyAndHash(stolen.includes('psk') ? s.psk! : random32());
        else {
          const [a, b] = DH_KEYS[token]!;
          const pair = mine.get(a) ?? mine.get(b), other = seen.get(mine.has(a) ? b : a);
          await state.mixKey(pair && other ? dh(pair, other) : random32()); // nothing better than a guess
        }
      }
      const text = await state.decryptAndHash(rest);
      if (target === `message_${n + 1}`) return same(text, texts[n]!);
    }
    return same(await (await state.split())[0].decryptWithAd(EMPTY, record), RECORD);
  } catch { return false; }
}

/** Run one attack for real and report whether it succeeded. */
async function runAttack(one: Case): Promise<Outcome<boolean>> {
  const { pattern, attack, target, stolen } = one;
  const where = target === 'transport' ? 'the transport record' : `message ${target.at(-1)}`;
  const values_needed = attack === 'compromise' ? tokensUntil(one) : [];
  const values_missing = values_needed.filter((token) => !canCompute(token, stolen));
  const evidence = { pattern, attack, target, values_needed, values_missing };
  if (attack === 'static_key_swap') {
    const answer = await swap(pattern, stolen);
    const why = answer
      ? `The ${pattern} handshake finished with the attacker, and the attacker opened the first record of the initiator.`
      : `The ${pattern} handshake stopped at message 2, because the attacker did not have the pre-shared key.`;
    return { answer, why, evidence };
  }
  if (attack === 'replay') {
    const answer = await replayOld(pattern, target);
    const why = answer
      ? `The responder accepted the recorded ${where} of ${pattern}. Nothing in it depends on a fresh key of the responder.`
      : `The responder refused the recorded ${where} of ${pattern}. It was sealed for an older ephemeral key of the responder.`;
    return { answer, why, evidence };
  }
  const answer = await compromise(pattern, target, stolen);
  const why = values_needed.length === 0
    ? `The payload of ${where} of ${pattern} was sent before any shared secret existed, so it was in the clear.`
    : answer
      ? `The attacker opened ${where} of ${pattern}. The stolen secrets gave it every value that it needed: ${values_needed.join(', ')}.`
      : `The attacker could not open ${where} of ${pattern}. It could not compute ${values_missing.join(' and ')}.`;
  return { answer, why, evidence };
}

export async function runCases(cases: readonly Case[]): Promise<Outcome<boolean>[]> {
  const outcomes: Outcome<boolean>[] = [];
  for (const one of cases) outcomes.push(await runAttack(one));
  return outcomes;
}

/** One fresh game for the browser Challenge. */
export function createNoiseAttackGame(cases: readonly Case[] = drawCases()): StudentGame<boolean[]> {
  return createScenarioGame(rules, {
    info: { cases: structuredClone(cases) as Case[], patterns: patternFacts(cases) },
    names: cases.map((one) => `attack ${one.case}`),
    run: () => runCases(cases),
  });
}
