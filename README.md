# crypto-lab-noise-pipe

> `Noise Protocol` · `X25519` · `AES-256-GCM` · `HKDF-SHA-256`

## What It Is

The **Noise Protocol Framework** is a framework for constructing cryptographic handshake protocols from composable patterns. Instead of negotiating cipher suites like TLS, you choose a **handshake pattern** — a fixed sequence of **X25519** (Curve25519 ECDH) Diffie-Hellman operations — and the security properties follow deterministically from the pattern definition. Key material is derived throughout the handshake using **HKDF-SHA-256** applied to the chaining key and each new DH output (`MixKey` is `ck, temp_k = HKDF(ck, input_key_material, 2)`), while the running handshake hash `h` is updated separately by `MixHash` and bound into every AEAD call as associated data rather than fed to HKDF (spec §5.2); once the handshake completes, both parties hold symmetric **AES-256-GCM** transport keys with independent send and receive nonce counters. The security model is asymmetric during the handshake (static and ephemeral Diffie-Hellman key pairs) and symmetric during transport (256-bit-keyed AEAD encryption). The optional PSK mode used in IKpsk2 adds a pre-shared symmetric secret as a post-quantum defensive hedge without changing the handshake round-trips.

## When to Use It

- **You need a secure channel without TLS PKI** — Noise eliminates certificate authorities and in-protocol cipher-suite negotiation, so there is no in-protocol downgrade path; the pattern chosen at design time determines all authentication and secrecy properties with no runtime negotiation. Two responsibilities stay with the application: any version or pattern choice it negotiates *before* the handshake must be bound into the prologue (or another authenticated context) or downgrade returns through that door, and the static public keys still need a trustworthy distribution mechanism — no CA does not mean no trust bootstrap.
- **You need precisely scoped authentication** — patterns such as XX (mutual), NK (known responder static key), NN (anonymous), and IKpsk2 (mutual + PSK) let you express exactly the authentication model your application requires, not whatever TLS negotiates.
- **You are building a peer-to-peer or embedded transport** — Noise is designed for application-layer use where PKI infrastructure is absent or impractical, such as VPN tunnels, IoT devices, or payment-channel networks.
- **You require proven forward secrecy** — every **interactive** Noise pattern derives its **transport** keys from per-session ephemeral X25519 key pairs contributed by *both* parties, so recorded transport traffic stays secure even if long-term static keys are later compromised. Read that as scoped to transport, not to the whole session, and to the interactive patterns — the only kind this demo runs. The spec's three one-way patterns (N, K, X — §7.4) carry only the sender's `e` and never run `ee`, and §7.7 grades even their **transport** payloads destination 2, so a later theft of the recipient's static key decrypts a recorded one-way stream. Patterns that pre-share the responder's static key (NK, KK, XK, IK, IKpsk2) encrypt their **first message payload** before the ephemeral-ephemeral DH runs, using only `es` and `ss`. The Noise spec's payload-security table grades that payload destination 2 — "encryption to a known recipient, forward secrecy for sender compromise only" — so an attacker who records the handshake and later steals the responder's static key can decrypt it. In IK and IKpsk2 that first message also carries the initiator's static key, so its identity falls the same way (spec §7.8 grade 4: encrypted, but without forward secrecy). This is the same trade-off as TLS 1.3 0-RTT early data, and it is what buys the round trip these patterns save. One further direction-specific caveat (spec §7.7): in patterns starting with K or I, the responder is guaranteed only weak forward secrecy for the transport messages it sends until it receives a transport message from the initiator. With XX or NX nothing confidential belongs in message 1 at all: that message is a bare `-> e`, which §7.7 grades source 0 / destination 0 — "[n]o confidentiality. This payload is sent in cleartext." Their first *encrypted* payload is message 2, keyed after `ee` and graded destination 1 (forward secret, though the sender has not yet authenticated the recipient).
- **Do not use Noise** when you need interoperability with existing TLS-based infrastructure (web servers, browsers, HTTPS APIs) — Noise is not TLS and does not speak the TLS record protocol.
- **Do NOT treat this as production code** — it is a teaching demo for stepping through handshake patterns, not a hardened Noise implementation.

**Standards reviewed 15 November 2026:** the forward-secrecy scope above was re-checked against the [Noise Protocol Framework specification, revision 34](https://noiseprotocol.org/noise.html). §7.4 gives the one-way patterns as `N: -> e, es`, `K: -> e, es, ss` and `X: -> e, es, s, ss` — one ephemeral, the sender's, and no `ee` token. §7.5 gives the fundamental interactive patterns, each of which carries an `e` from both parties and an `ee`. §7.7 states that "[f]or one-way handshakes, the below-listed security properties apply to the handshake payload as well as transport payloads" and lists N, K and X at destination 2. Re-checked the same day: §7.7 grades the opening `-> e` of NX and XX source 0 / destination 0, so neither pattern gives a message-1 payload forward secrecy — it has no confidentiality at all; and §5.2 defines `MixKey(input_key_material)` as `ck, temp_k = HKDF(ck, input_key_material, 2)`, with `h` updated only by `MixHash(data)` and handed to `EncryptAndHash` as associated data, so the handshake hash is not an HKDF input. The TLS comparisons shown for KX and XK were re-checked against [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html) §1.3 ("All handshake messages after the ServerHello are now encrypted") and [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849.html) §1, which calls the plaintext SNI in ClientHello "perhaps the most sensitive information left unencrypted in TLS 1.3".

## Live Demo

**[systemslibrarian.github.io/crypto-lab-noise-pipe](https://systemslibrarian.github.io/crypto-lab-noise-pipe/)**

Select from thirteen handshake patterns (NN, NK, NX, KN, IN, KX, XN, XK, KK, IX, IK, XX, IKpsk2). The demo opens on **NN** — the simplest complete handshake (two ephemeral keys, one DH, no identities) — and offers a **guided path** (NN → NK → XX → IKpsk2) with a "what's new in this pattern vs the last" banner, so a newcomer meets one new idea at a time before the full thirteen-pattern grid. Patterns are ordered simplest → most complex throughout.

An **"Anatomy of a token"** onboarding step animates the DH-token notation directly: pick `ee`/`es`/`se`/`ss` and watch the two labeled key icons (e.g. *my ephemeral* × *their static*) slide into a DH mixer that emits the chaining-key update — and toggling **Initiator ↔ Responder** physically swaps which operand is yours, making the role-dependent `es`/`se` flip concrete instead of a tooltip.

Step through each handshake message one at a time, observing real X25519 DH scalar multiplications (each shown as **which two public keys were multiplied**, not just an output blob), chaining-key evolution via HKDF-SHA-256, and running handshake-hash updates. The per-party state is split into two captioned tracks — a **transcript** lane for `h` ("everything said so far, hashed — binds every handshake byte into one fingerprint") and a **key-schedule** lane for `ck→k` ("the secret that grows with each DH") — and each token is labeled *binds to transcript* and/or *adds to key schedule* as it fires. A **segmented on-the-wire byte-block view** shows each message's bytes (ephemeral pubkey · encrypted/plaintext static · AEAD tag), lighting up when the static key becomes **encrypted** (a `k` now exists) versus sent in the clear — making identity hiding visible per pattern. A **predict-before-you-step** prompt lets you commit to an answer and then reveals whether only `h` changes or `h` and `ck/k` both change.

After handshake completion, encrypt and decrypt plaintext messages using the derived AES-256-GCM transport keys with live nonce tracking; a Pattern Comparison panel shows NN, XX, IK, and IKpsk2 side-by-side, and a WireGuard Deep Dive panel maps IKpsk2 token-by-token to WireGuard's actual Initiator and Responder messages.

The **Break it** panel proves security properties by live attack rather than by badge — bit-flip tamper (AEAD tag), responder-static swap run as a genuine impersonation — the attacker holds the private key for the substituted `rs` and answers in the responder's place, so IK/NK/XK/KK complete the handshake with it and hand it the *same transport key* the initiator derived, while IKpsk2 refuses because the attacker never had the PSK — transport nonce reuse (leaking the plaintext XOR), PSK mismatch, message replay, and a **forward-secrecy demonstration**: it records a transport message, then "compromises" both static private keys *after the fact* and shows the recorded ciphertext still cannot be decrypted (the session key came from the discarded ephemeral DH), contrasted against a hypothetical static-only channel that the same attacker decrypts instantly.

The last tab is a Python **Challenge**. Students predict which attacks on a handshake succeed.

## Challenge: Which Attacks Succeed?

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-noise-pipe/#challenge) lets students write and run Python in the page. It has one exercise, at intermediate level.

| The program receives | It must return |
| --- | --- |
| six attacks, each with a pattern, a kind of attack, a target and the secrets that were stolen, and the token lists of these patterns | a list of six answers: `True` if the attack succeeds, and `False` if not |

A game is won only when all answers agree with the lab. The lab computes no outcome before it has the answers. It then plays every session with the handshake code of this page and really runs the attack: a swapped static key, a replayed message, or an attacker with stolen secrets.

| Program | Predicted wins | Why |
| --- | --- | --- |
| The worked solution | every game | It asks whether the attacker can compute every value that is in the key. |
| The starter, which answers `False` for everything | none | In every game at least two attacks succeed. |
| A program that asks for one value instead of every value | none | In every game a stolen secret gives one value and another one is missing. |
| The best guess without the facts | 1 in 50 | The answers are drawn first, and the 50 possible lists are equally likely. |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. A swap on a pattern without a static key of the responder is not in the game, as on the page.

The rules of the game are in `src/challenge/which-attacks-succeed.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `noise-pipe-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else. Python's standard library has no AES-GCM, so the kit seals its records with HMAC. Its source is in [`python/`](python/), with its own [README](python/README.md).

## What Can Go Wrong

- **Wrong pattern chosen for the threat model** — selecting NN when authentication is required means either party can be impersonated by anyone; Noise provides no runtime negotiation or fallback to detect this mismatch.
- **IK or IKpsk2 with an unverified static key** — these patterns assume the initiator already holds the responder's authentic static public key; if this key is substituted by an attacker (e.g., via a compromised key-distribution channel), the responder can be fully impersonated without breaking X25519.
- **AES-256-GCM nonce counter exhaustion** — the transport nonce is a 64-bit counter, and reusing one under the same key would be catastrophic for AES-GCM's authentication and confidentiality. Noise's answer is to make exhaustion a hard stop rather than a wraparound: the spec reserves the maximum value 2⁶⁴−1, and requires that once incrementing `n` reaches it, any further encrypt or decrypt call **signals an error to the caller** (spec §5.1) — a spec-compliant session therefore refuses to continue rather than repeating a nonce. The failure mode to design for is an application that must rekey or reconnect after 2⁶⁴−1 messages, not one that silently loses confidentiality. *(Demo caveat: this teaching implementation tracks the nonce as a JavaScript `number` and trips its "must rekey" guard at 2⁵³−1, the largest exactly-representable integer, rather than the spec ceiling of 2⁶⁴−1. The behaviour is faithful; the exact threshold is an approximation. A production build would use a BigInt or 64-bit counter.)*
- **PSK reuse in IKpsk2** — the pre-shared key must be rotated out-of-band; a long-lived PSK that is never rotated steadily erodes its post-quantum and identity-hiding contributions, especially if the PSK is shared across multiple sessions.
- **Handshake hash not bound at the application layer** — if the application does not verify the channel binding (the final handshake hash) out-of-band or via a higher-level protocol message, a network-level adversary can attempt session confusion attacks across concurrent connections.

## Real-World Usage

- **WireGuard** — uses the Noise IKpsk2 pattern as its entire VPN handshake; the pattern's mutual static-key authentication, ephemeral forward secrecy, and PSK layer map directly to WireGuard's Initiator and Responder handshake messages ([WireGuard paper, Donenfeld 2017](https://www.wireguard.com/papers/wireguard.pdf)).
- **Lightning Network** — BOLT #8 specifies Noise_XK_secp256k1_ChaChaPoly_SHA256 for encrypted transport between Lightning nodes, providing forward secrecy and responder identity hiding without a PKI.
- **WhatsApp** — the transport layer between WhatsApp clients and servers uses a Noise-based protocol, providing forward secrecy and mutual authentication independently of the Signal end-to-end encryption layer.
- **libp2p** — the peer-to-peer networking library used by IPFS and Ethereum clients implements Noise XX as its default secure channel protocol (libp2p Noise spec), providing mutual authentication and identity hiding for both peers.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Pattern Selector, Handshake, Transport.** Trevor Perrin, “The Noise Protocol Framework,” revision 34, 2018. [noiseprotocol.org (revision 34)](https://noiseprotocol.org/noise.html). Pattern Selector: The specification this lab implements, in revision 34. §7.5 lists the twelve fundamental interactive patterns this panel offers next to IKpsk2, and §7.7 and §7.8 give the payload-security and identity-hiding grades its notes follow. Handshake: §5.2 defines MixKey, which feeds each DH output with the chaining key ck to HKDF, and MixHash, which folds every handshake byte into h: the two tracks this panel steps through. Transport: §5.1 makes the transport nonce a 64-bit counter and has any further encrypt or decrypt call signal an error once it reaches 2⁶⁴−1, so a session stops rather than reuse a nonce.
- **Pattern Selector.** Nadim Kobeissi, Georgio Nicolas and Karthikeyan Bhargavan, “Noise Explorer: Fully Automated Modeling and Verification for Arbitrary Noise Protocols,” 2019 IEEE European Symposium on Security and Privacy (EuroS&P), 2019, pp. 356–370. [doi:10.1109/eurosp.2019.00034](https://doi.org/10.1109/eurosp.2019.00034). Pattern Selector: The forward-secrecy and identity-hiding notes on each pattern follow the grades the Noise spec gives in §7.7 and §7.8. Noise Explorer turns a handshake pattern into a model for automated verification and checks it against an active attacker. It confirms the spec’s stated security goals for 12 fundamental patterns, gives precise properties for the rest, and its online compendium reports what each message guarantees to each party.
- **Pattern Selector, Compare.** Guillaume Girol, Lucca Hirschi, Ralf Sasse, Dennis Jackson, Cas Cremers and David Basin, “A Spectral Analysis of Noise: A Comprehensive, Automated, Formal Analysis of Diffie-Hellman Protocols,” 29th USENIX Security Symposium, 2020. [Official source (no DOI)](https://www.usenix.org/conference/usenixsecurity20/presentation/girol). Pattern Selector: Ties each informal security level in the Noise spec to a formal claim by computing the strongest threat model under which each pattern stays secure. It also finds assumptions the spec leaves unstated, and cases where a higher spec grade gives strictly worse security. Read the grades shown here as the spec’s claims, not as proofs. Compare: Separates patterns the spec grades alike, and finds a group of them for which another Noise pattern gives strictly better guarantees. Worth knowing before choosing a pattern from a side-by-side table.
- **Handshake.** Benjamin Dowling, Paul Rösler and Jörg Schwenk, “Flexible Authenticated and Confidential Channel Establishment (fACCE): Analyzing the Noise Protocol Framework,” Public-Key Cryptography — PKC 2020, LNCS 12110, 2020, pp. 341–373. [doi:10.1007/978-3-030-45374-9_12](https://doi.org/10.1007/978-3-030-45374-9_12). Handshake: Noise sends encrypted payloads as soon as any key exists, before the parties are authenticated, and its guarantees grow message by message: the progression this panel shows as ck and k change. The paper builds a computational model for handshakes that work in stages like this and proves eight of the fifteen basic patterns. The conference paper works through XK; the full version (IACR ePrint 2019/436) has all eight.
- **Break it.** Whitfield Diffie, Paul C. van Oorschot and Michael J. Wiener, “Authentication and Authenticated Key Exchanges,” Designs, Codes and Cryptography 2(2), 1992, pp. 107–125. [doi:10.1007/bf00124891](https://doi.org/10.1007/bf00124891). Break it: Why a Diffie-Hellman exchange needs authentication: an attacker in the middle who substitutes its own public keys can end up sharing a key with each side. Card 2 runs one half of that against a pattern that trusts a pre-known rs nobody verified: the attacker answers in the responder’s place and ends up holding the initiator’s transport key. The paper’s Station-to-Station protocol authenticates the exchange with signatures, where Noise uses DH with static keys, and the paper defines perfect forward secrecy, the property card 6 shows holding when both static keys are stolen after the session.
- **Break it.** Hanno Böck, Aaron Zauner, Sean Devlin, Juraj Somorovsky and Philipp Jovanovic, “Nonce-Disrespecting Adversaries: Practical Forgery Attacks on GCM in TLS,” USENIX Workshop on Offensive Technologies (WOOT 2016), 2016. [IACR ePrint 2016/475](https://eprint.iacr.org/2016/475). Break it: Card 3 shows what a repeated AES-GCM nonce costs confidentiality, the XOR of two plaintexts; this paper shows what it costs authenticity in deployed TLS. An Internet-wide scan found 184 HTTPS servers repeating nonces, which fully breaks the authenticity of their connections, and a proof of concept injects content into such sessions. Noise rules the repeat out by counting nonces and refusing to let the counter wrap.
- **Break it, WireGuard.** Jason A. Donenfeld, “WireGuard: Next Generation Kernel Network Tunnel,” Network and Distributed System Security Symposium (NDSS 2017), 2017. [doi:10.14722/ndss.2017.23160](https://doi.org/10.14722/ndss.2017.23160). Break it: Core Noise has no replay protection, which is why the replay test here gets through. WireGuard adds its own: the initiator puts an encrypted TAI64N timestamp in its first message, and the responder drops any that is not newer than the last one it accepted from that peer. WireGuard: The protocol this panel maps token by token: a one-round-trip key exchange based on Noise IK, ChaCha20-Poly1305 for transport, and cookie messages against denial of service.
- **WireGuard.** Benjamin Dowling and Kenneth G. Paterson, “A Cryptographic Analysis of the WireGuard Protocol,” Applied Cryptography and Network Security — ACNS 2018, LNCS 10892, 2018, pp. 3–21. [doi:10.1007/978-3-319-93387-0_1](https://doi.org/10.1007/978-3-319-93387-0_1). WireGuard: The first computational analysis of WireGuard’s key exchange. Resisting key-compromise impersonation depends on the initiator’s first transport message, which works as key confirmation; because that message is encrypted under the session key, the handshake alone cannot be proven to give an indistinguishable key. The authors add one message, without adding a round trip, to get that proof.
- **WireGuard.** Benjamin Lipp, Bruno Blanchet and Karthikeyan Bhargavan, “A Mechanised Cryptographic Proof of the WireGuard Virtual Private Network Protocol,” 2019 IEEE European Symposium on Security and Privacy (EuroS&P), 2019, pp. 231–246. [doi:10.1109/eurosp.2019.00026](https://doi.org/10.1109/eurosp.2019.00026). WireGuard: A machine-checked CryptoVerif proof of the whole WireGuard protocol as it is, transport messages included: message secrecy, forward secrecy, mutual authentication, session uniqueness, and resistance to key-compromise impersonation, identity mis-binding and replay. It also discusses how strong WireGuard’s identity hiding is; compare the IKpsk2 identity-hiding note in the Pattern Selector.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`, and Related Demos below comes from `src/related.json`. Run `npm run reading:write` after editing either; the build runs `npm run reading:check`. The [bibliographic verification record](docs/doi-verification.json) records the DOI, byline and edition checks for each entry, including catalog discrepancies.

## How to Run Locally

Use Node.js 24 to match the CI runtime.

```bash
git clone https://github.com/systemslibrarian/crypto-lab-noise-pipe
cd crypto-lab-noise-pipe
npm install
npm run dev
```

## Correctness & Tests

The handshake is a real, spec-faithful implementation (CipherState / SymmetricState / HandshakeState, PSK, Split, Rekey) — not a mock. To keep it honest, `npm test` runs a Vitest suite that:

- **Cross-checks the full handshake against published Noise test vectors** from the [noise-c](https://github.com/rweather/noise-c) suite (also reproduced verbatim by Rust `snow` and Haskell `cacophony`). For `NN`, `XX`, `KK`, and `IK` it asserts every handshake message's exact wire bytes, the final handshake hash (channel binding), and the post-`Split()` transport ciphertexts — byte for byte.
- **Anchors the primitives** with known-answer tests: X25519 (RFC 7748 §6.1), HKDF-SHA-256 (RFC 5869 Test Case 1), SHA-256 and AES-256-GCM (NIST) digests, and the AES-GCM nonce encoding (Noise §12.4, big-endian).
- **Verifies structural invariants and failure modes** across every advertised pattern: both parties derive matching transport keys, AEAD rejects bit-flips and wrong keys, a substituted responder static key lets an impersonator complete the handshake and derive the initiator's transport key (IK/NK/XK — the pre-known `rs` is trusted unconditionally) while IKpsk2 stops the same attacker for want of the PSK, mismatched PSKs break the handshake, and replayed first messages are (correctly) accepted since core Noise has no replay protection.

These vectors caught a real bug during development: AES-GCM nonces were being encoded little-endian instead of big-endian, which silently corrupted every message after the first keyed one (`n >= 1`). The fix is anchored by the KATs above.

The Challenge adds:

- 11 unit tests: scenarios worked out by hand and run with the lab's own code, the win and lose check, fresh scenarios, and every refused answer.
- 15 tests of the Python kit, which run with `npm test` and need only Python 3.10 or newer.
- 13 browser tests that run real Python in the page, with an axe check of the finished panel at three widths.
- `npm run test:challenge-mutations`, which makes 5 deliberate mistakes in the rules, one at a time, and requires a named test to fail for each. The record is `mutation-evidence-challenge.json`.

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Ratchet Wire](https://systemslibrarian.github.io/crypto-lab-ratchet-wire/)
- [X3DH Wire](https://systemslibrarian.github.io/crypto-lab-x3dh-wire/)
- [Hybrid Wire](https://systemslibrarian.github.io/crypto-lab-hybrid-wire/)
- [MLS Group](https://systemslibrarian.github.io/crypto-lab-mls-group/)
- [SSH Handshake](https://systemslibrarian.github.io/crypto-lab-ssh-handshake/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
