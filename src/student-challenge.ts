import starter from '../python/starters/which_attacks_succeed.py?raw';
import solution from '../python/solutions/which_attacks_succeed.py?raw';
import { mountScenarioPanel } from './challenge/panel';
import { createNoiseAttackGame } from './challenge/which-attacks-succeed';

export function mountNoisePipeChallenge(panel: HTMLElement, reveal: () => void): void {
  mountScenarioPanel(panel, {
    lab: 'noise-pipe',
    level: 'Intermediate',
    goal: 'Predict which attacks on a Noise handshake succeed, from the tokens of its pattern and the secrets that were stolen.',
    intro:
      'In Break it you ran attacks one at a time and saw the result. Now you get six attacks on different patterns, and the attacker has stolen different secrets each time. You write the rule that says which attacks work. Then the lab runs every handshake and every attack with its own code, and compares.',
    rules:
      'Every game has 6 new attacks. At least 2 of them succeed, and at least 2 fail. There are 50 possible lists of answers and all are equally likely, so guessing wins about 1 game in 50. You win a game when all 6 predictions are right. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.',
    exercise: {
      id: 'which-attacks-succeed',
      label: 'Judge six attacks',
      description:
        'Every attack has a pattern, a target and a list of stolen secrets. In a static key swap, the attacker puts its own key in place of the static key of the responder that the initiator knew beforehand, and answers in place of the responder. In a replay, the attacker sends a recorded message of the initiator to the real responder in a new session. In a compromise, the attacker records a whole session, later steals some of its secrets and tries to read the target.',
      inputHint:
        'Return a list of 6 answers, in the order of the cases: True if the attack succeeds, False if not.',
      apiHint:
        'def predict(scenario) -> list[bool]. Call scenario.info() with nothing between the parentheses. It returns a dictionary with "cases" and "patterns". Each case has "case", its name, "pattern", "attack", "target" and "stolen". "attack" is "static_key_swap", "replay" or "compromise". "target" is "message_1", "message_2" or "message_3" for the payload of that message, or "transport" for the first record after the handshake. "stolen" is a list that can hold "initiator_static", "responder_static", "initiator_ephemeral", "responder_ephemeral" and "psk". "patterns" gives for each pattern "known_before", the static keys known before the handshake, and "messages", a list of token lists. The initiator sends the first message, and then the sides take turns.',
      explanation:
        'The success rate is the percentage of fresh scenarios for which all your predictions were right. The result is about these three attacks on the patterns of this lab. It does not say how likely a theft is, and it does not cover protections that an application adds, such as the timestamp in WireGuard.',
      card: {
        construction:
          'The thirteen patterns are the ones in the Pattern Selector. A payload is sealed after all tokens of its message have been processed. A token of two letters names a Diffie-Hellman value. The first letter belongs to the initiator and the second to the responder: "e" is the ephemeral key and "s" is the static key. A private key of either side, together with the public key of the other side, gives this value.',
        game: 'A swap succeeds when the attacker opens the first record of the initiator. A replay succeeds when the responder accepts the target message. To replay message 3, the attacker sends the recorded message 1 first and lets the responder answer. A compromise succeeds when the attacker reads the target.',
        budget: 'Reading the scenario is free, and you may do it up to 8 times. You get one list of answers per game.',
        predict:
          'Suppose that both static private keys of a session are stolen after it has ended. Before you run anything, decide whether this opens the payload of message 1, the transport record, both or neither.',
        notes: [
          'The attacker sees every byte on the network, and it knows the static public keys that were exchanged before the handshake.',
          'A payload that is sent before there is any key is in the clear.',
          '"e" and "s" send a public key. They add no secret to the key.',
        ],
        links: [
          { href: 'https://noiseprotocol.org/noise.html', label: 'The Noise Protocol Framework, revision 34' },
          { href: 'https://doi.org/10.1109/eurosp.2019.00034', label: 'Noise Explorer: automated verification of Noise patterns' },
        ],
      },
      starter,
      solution,
      solutionTitle: 'Collect every token up to the target.',
      prediction: 'Every fresh game is won: 100% success.',
      solutionExplanation:
        'For a compromise, the program collects all secret tokens from message 1 up to the target. The key that seals the target contains all of them, so the attacker needs every one. One private key of either side is enough for each Diffie-Hellman value. This is why a stolen static key of the responder opens message 1 of NK, but not the transport record: that one also needs ee, and ee has only ephemeral keys. A swap always works when the pattern trusts a key that the attacker could replace, unless a pre-shared key is also needed. A replayed message 1 is always accepted, because the responder has not added anything fresh yet. A replayed message 3 fails, because its key contains the ephemeral key of the old session.',
      createGame: () => createNoiseAttackGame(),
    },
    returnShape:
      'In this lab, <code>predict(scenario)</code> returns a list of 6 answers, for example <code>return [True, False, False, True, False, False]</code>.',
    classroom: {
      steps: [
        'Run the starter without changing it. Take one compromise case and write down every secret token up to the target.',
        'Write next to each token which stolen key gives it, and decide all six answers on paper.',
        'Finish the program and compare your measured success with your prediction.',
        'Change the solution so that one computed value is enough. Find an attack that it gets wrong and name the missing value.',
        'Compare NK and NX when the static key of the responder is stolen later. Say what each pattern loses, and what NK gains in return.',
      ],
      handIn: 'Hand in your program, the exported results and your answers to the last two steps.',
    },
  }, reveal);
}
