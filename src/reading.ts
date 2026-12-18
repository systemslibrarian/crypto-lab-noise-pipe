/**
 * Further reading — the papers this lab teaches from, by panel.
 *
 * The data has the same shape as Hidden Bit's shared `ReadingData`
 * (crypto-lab-hidden-bit/experiments, release 2026.12.10.1) and the same markup and
 * class names as MuSig Gate's copy, so the lab can switch to the shared renderer
 * without changing this data.
 *
 * The section is static HTML in index.html and a list in README.md, both generated
 * from this file. `test/reading.test.ts` fails if either drifts; run
 * `UPDATE_READING=1 npx vitest run test/reading.test.ts` to rewrite them.
 *
 * Every citation was checked on 18 Dec 2026 (title, authors, venue, volume, pages,
 * year) against Crossref, DBLP or the publisher's page. `library` is the paper's ID
 * in the Master Catalog. A paper with no DOI (USENIX Security does not issue them)
 * links to the publisher's official page instead.
 */

export interface ReadingPaper {
  readonly doi?: string;
  readonly url?: string;
  readonly cite: string;
  readonly short: string;
  readonly library: string;
  readonly checkedUtc: string;
}

export interface ReadingData {
  readonly papers: Readonly<Record<string, ReadingPaper>>;
  readonly exhibits: Readonly<Record<string, readonly { readonly paper: string; readonly why: string }[]>>;
  readonly labels: Readonly<Record<string, string>>;
}

const CHECKED = '2026-12-18T00:00:00Z';

export const READING_DATA = {
  papers: {
    noiseExplorer: {
      doi: '10.1109/eurosp.2019.00034',
      cite: 'Nadim Kobeissi, Georgio Nicolas and Karthikeyan Bhargavan, “Noise Explorer: Fully Automated Modeling and Verification for Arbitrary Noise Protocols,” 2019 IEEE European Symposium on Security and Privacy (EuroS&P), 2019, pp. 356–370',
      short: 'Kobeissi, Nicolas and Bhargavan (EuroS&P 2019)',
      library: 'EP2018-0766',
      checkedUtc: CHECKED,
    },
    spectral: {
      url: 'https://www.usenix.org/conference/usenixsecurity20/presentation/girol',
      cite: 'Guillaume Girol, Lucca Hirschi, Ralf Sasse, Dennis Jackson, Cas Cremers and David Basin, “A Spectral Analysis of Noise: A Comprehensive, Automated, Formal Analysis of Diffie-Hellman Protocols,” 29th USENIX Security Symposium, 2020',
      short: 'Girol et al. (USENIX Security 2020)',
      library: 'CL465',
      checkedUtc: CHECKED,
    },
    facce: {
      doi: '10.1007/978-3-030-45374-9_12',
      cite: 'Benjamin Dowling, Paul Rösler and Jörg Schwenk, “Flexible Authenticated and Confidential Channel Establishment (fACCE): Analyzing the Noise Protocol Framework,” Public-Key Cryptography — PKC 2020, LNCS 12110, 2020, pp. 341–373',
      short: 'Dowling, Rösler and Schwenk (PKC 2020)',
      library: 'EP2019-0436',
      checkedUtc: CHECKED,
    },
    wireguard: {
      doi: '10.14722/ndss.2017.23160',
      cite: 'Jason A. Donenfeld, “WireGuard: Next Generation Kernel Network Tunnel,” Network and Distributed System Security Symposium (NDSS 2017), 2017',
      short: 'Donenfeld (NDSS 2017)',
      library: 'CL18915',
      checkedUtc: CHECKED,
    },
    dowlingPaterson: {
      doi: '10.1007/978-3-319-93387-0_1',
      cite: 'Benjamin Dowling and Kenneth G. Paterson, “A Cryptographic Analysis of the WireGuard Protocol,” Applied Cryptography and Network Security — ACNS 2018, LNCS 10892, 2018, pp. 3–21',
      short: 'Dowling and Paterson (ACNS 2018)',
      library: 'EP2018-0080',
      checkedUtc: CHECKED,
    },
    lipp: {
      doi: '10.1109/eurosp.2019.00026',
      cite: 'Benjamin Lipp, Bruno Blanchet and Karthikeyan Bhargavan, “A Mechanised Cryptographic Proof of the WireGuard Virtual Private Network Protocol,” 2019 IEEE European Symposium on Security and Privacy (EuroS&P), 2019, pp. 231–246',
      short: 'Lipp, Blanchet and Bhargavan (EuroS&P 2019)',
      library: 'CL20299',
      checkedUtc: CHECKED,
    },
  },
  exhibits: {
    pattern: [
      {
        paper: 'noiseExplorer',
        why: 'The forward-secrecy and identity-hiding notes on each pattern follow the grades the Noise spec gives in §7.7 and §7.8. Noise Explorer turns a handshake pattern into a model for automated verification and checks it against an active attacker. It confirms the spec’s stated security goals for 12 fundamental patterns, gives precise properties for the rest, and its online compendium reports what each message guarantees to each party.',
      },
      {
        paper: 'spectral',
        why: 'Ties each informal security level in the Noise spec to a formal claim by computing the strongest threat model under which each pattern stays secure. It also finds assumptions the spec leaves unstated, and cases where a higher spec grade gives strictly worse security. Read the grades shown here as the spec’s claims, not as proofs.',
      },
    ],
    walkthrough: [
      {
        paper: 'facce',
        why: 'Noise sends encrypted payloads as soon as any key exists, before the parties are authenticated, and its guarantees grow message by message: the progression this panel shows as ck and k change. The paper builds a computational model for handshakes that work in stages like this and proves eight of the fifteen basic patterns. The conference paper works through XK; the full version (IACR ePrint 2019/436) has all eight.',
      },
    ],
    breakit: [
      {
        paper: 'wireguard',
        why: 'Core Noise has no replay protection, which is why the replay test here gets through. WireGuard adds its own: the initiator puts an encrypted TAI64N timestamp in its first message, and the responder drops any that is not newer than the last one it accepted from that peer.',
      },
    ],
    comparison: [
      {
        paper: 'spectral',
        why: 'Separates patterns the spec grades alike, and finds a group of them for which another Noise pattern gives strictly better guarantees. Worth knowing before choosing a pattern from a side-by-side table.',
      },
    ],
    wireguard: [
      {
        paper: 'wireguard',
        why: 'The protocol this panel maps token by token: a one-round-trip key exchange based on Noise IK, ChaCha20-Poly1305 for transport, and cookie messages against denial of service.',
      },
      {
        paper: 'dowlingPaterson',
        why: 'The first computational analysis of WireGuard’s key exchange. Resisting key-compromise impersonation depends on the initiator’s first transport message, which works as key confirmation; because that message is encrypted under the session key, the handshake alone cannot be proven to give an indistinguishable key. The authors add one message, without adding a round trip, to get that proof.',
      },
      {
        paper: 'lipp',
        why: 'A machine-checked CryptoVerif proof of the whole WireGuard protocol as it is, transport messages included: message secrecy, forward secrecy, mutual authentication, session uniqueness, and resistance to key-compromise impersonation, identity mis-binding and replay. It also discusses how strong WireGuard’s identity hiding is; compare the IKpsk2 identity-hiding note in the Pattern Selector.',
      },
    ],
  },
  labels: {
    pattern: 'Pattern Selector',
    walkthrough: 'Handshake',
    breakit: 'Break it',
    comparison: 'Compare',
    wireguard: 'WireGuard',
  },
} as const satisfies ReadingData;

const escape = (value: string): string =>
  value.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);

const href = (paper: ReadingPaper): string => (paper.doi ? `https://doi.org/${paper.doi}` : paper.url!);

const linkText = (paper: ReadingPaper): string => (paper.doi ? `doi:${paper.doi}` : 'Official source (no DOI)');

/** One entry per paper, in the papers' declared order, with every panel that cites it. */
export function readingEntries(data: ReadingData): { paper: ReadingPaper; exhibits: string[]; notes: string[] }[] {
  const ids = Object.keys(data.exhibits);
  return Object.keys(data.papers).flatMap((key) => {
    const exhibits = ids.filter((id) => data.exhibits[id]?.some((entry) => entry.paper === key));
    if (!exhibits.length) return [];
    return [
      {
        paper: data.papers[key]!,
        exhibits: exhibits.map((id) => data.labels[id] ?? id),
        notes: exhibits.flatMap((id) =>
          data.exhibits[id]!.filter((entry) => entry.paper === key).map((entry) => `${data.labels[id] ?? id}: ${entry.why}`),
        ),
      },
    ];
  });
}

/** The inside of `<section id="further-reading">`, one list item per line. */
export function renderReadingSection(data: ReadingData = READING_DATA): string {
  const items = readingEntries(data).map(
    ({ paper, exhibits, notes }) =>
      `<li data-paper-id="${escape(paper.library)}"><span class="reading-refs">${escape(exhibits.join(', '))}</span> ${escape(paper.cite)}. <a href="${escape(href(paper))}">${escape(linkText(paper))}</a><p class="reading-why">${escape(notes.join(' '))}</p></li>`,
  );
  return [
    '<h2 id="further-reading-title">Further reading</h2>',
    '<p>The papers behind the panels above. Each note says which panel draws on the paper and what to look for in it.</p>',
    '<ul class="reading-list">',
    ...items,
    '</ul>',
  ].join('\n');
}

/** The README list, generated from the same data. */
export function readingMarkdown(data: ReadingData = READING_DATA): string {
  return (
    readingEntries(data)
      .map(
        ({ paper, exhibits, notes }) =>
          `- **${exhibits.join(', ')}.** ${paper.cite}. [${linkText(paper)}](${href(paper)}) — ${notes.join(' ')} (Catalog ${paper.library}; metadata checked ${paper.checkedUtc.slice(0, 10)}.)`,
      )
      .join('\n') + '\n'
  );
}
