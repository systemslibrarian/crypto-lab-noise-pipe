# Noise Pipe Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-noise-pipe/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/which_attacks_succeed.py` and read it. It prints the six attacks and the messages of each pattern.
2. Run it. It says that every attack fails, so it wins no games yet.

   ```sh
   python3 run_game.py starters/which_attacks_succeed.py
   ```

3. Finish the program, so that it names exactly the attacks that succeed.

On Windows, type `py` instead of `python3`.

## The exercise

Six attacks run against Noise handshakes. Each attack has its own pattern, one of the thirteen on the
page. Which attacks succeed?

`scenario.info()` returns a dictionary:

| Name | Value |
| --- | --- |
| `cases` | a list of six attacks, each a dictionary with `case`, `pattern`, `attack`, `target` and `stolen` |
| `patterns` | a dictionary with the patterns of this game. Each has `known_before`, the static keys that the other side knew before the handshake, and `messages`, the tokens of each message |

The initiator sends the first message, and then the two sides take turns. The tokens are the ones on the
page: `e`, `s`, `ee`, `es`, `se`, `ss` and `psk`. There are three kinds of attack:

| `attack` | What the attacker does | It succeeds when |
| --- | --- | --- |
| `static_key_swap` | replaces the static key of the responder that the initiator knew beforehand with its own, and answers in place of the responder | the handshake finishes and the attacker opens the first record of the initiator |
| `replay` | sends a recorded message of the initiator again, to the real responder in a new session. For `message_3` it first sends the recorded message 1 | the responder accepts the message named in `target` |
| `compromise` | records a whole session and later steals some secrets of that session | the attacker reads the payload named in `target` |

`target` is `message_1`, `message_2` or `message_3` for the payload of a handshake message, or
`transport` for the first record after the handshake, from the initiator to the responder. `stolen` lists
what the attacker has: `initiator_static`, `responder_static`, `initiator_ephemeral` and
`responder_ephemeral` are private keys, and `psk` is the pre-shared key. In all attacks the attacker
knows the static public keys that were exchanged before the handshake.

`predict(scenario)` must return a list of six answers, in the same order as `cases`: `True` if the attack
succeeds, `False` if not.

You win a game when all six answers are right. At least two attacks succeed and at least two fail.
Guessing wins about 1 game in 50. You may call `scenario.info()` up to 8 times per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario.
The keys stay in the other process, and the attacks run only after your answer is in. Your program may
use 4 seconds for each game. An error, a broken rule or more time than that ends the whole run, and the
stopped game is not a win and not a loss.

## One difference from the page

The page seals payloads and records with AES-256-GCM. Python has no AES of its own, so this kit seals them
with HMAC-SHA-256. A sealed text still opens only with the right key, the right counter and the right
handshake hash, so the right answers are the same. X25519, HKDF, SHA-256 and the steps of the Noise
handshake are the real ones, written in plain Python.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the patterns, the handshake and the attacks.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, the separate process and small helper functions. You do not need
  to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it to protect real messages. Real
systems should use a maintained and reviewed library.
