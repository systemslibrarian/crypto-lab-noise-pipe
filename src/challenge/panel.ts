/**
 * Mounts the shared Challenge panel for a "predict" game, with the callout under the hero and the
 * older Challenge links. The lab's own words and its game come in through `ScenarioPanelOptions`.
 */
import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentExerciseCard,
  type StudentGame,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return []; }';

/** The same words in every lab. The first sign is the target emoji. */
const CALLOUT = '\u{1F3AF} Challenge \u2014 write your own attack in Python and measure it \u2192';

export interface ScenarioPanelOptions<A> {
  /** The part of the repository name after "crypto-lab-". */
  readonly lab: string;
  readonly level: 'Beginner' | 'Intermediate' | 'Advanced';
  readonly goal: string;
  readonly intro: string;
  readonly rules: string;
  readonly exercise: {
    readonly id: string;
    readonly label: string;
    readonly description: string;
    readonly inputHint: string;
    readonly apiHint: string;
    /** What the success rate means, and what it does not show. */
    readonly explanation: string;
    readonly card: StudentExerciseCard;
    readonly starter: string;
    readonly solution: string;
    readonly solutionTitle: string;
    readonly prediction: string;
    readonly solutionExplanation: string;
    readonly createGame: () => StudentGame<A[]>;
  };
  /** Trusted markup for the quick reference: what predict(scenario) returns here. */
  readonly returnShape: string;
  readonly classroom: { readonly steps: readonly string[]; readonly handIn: string };
}

function adaptPanel(panel: HTMLElement, returnShape: string): void {
  const items = [...panel.querySelectorAll('#student-python-reference li')];
  const shapes = items.find((item) => item.textContent?.startsWith('Return shapes:'));
  if (shapes) shapes.innerHTML = returnShape;
  // What a program received can be long. The box scrolls, also with the keyboard.
  const received = panel.querySelector<HTMLElement>('#student-trace');
  if (received) {
    received.tabIndex = 0;
    received.setAttribute('role', 'region');
    received.setAttribute('aria-label', 'What your program received');
  }
  // The box with the printed text has the same name as the section around it. A screen reader
  // would list two equal regions, so the box gets a name of its own.
  const printed = panel.querySelector('#student-output');
  printed?.removeAttribute('aria-labelledby');
  printed?.setAttribute('aria-label', 'Printed text');
}

/** The callout stands directly under the hero. A lab that redraws its hero calls this again. */
export function placeCallout(): void {
  const hero = document.querySelector('.cl-hero');
  if (!hero || hero.nextElementSibling?.classList.contains('challenge-callout')) return;
  document.querySelector('.challenge-callout')?.remove();
  // An <aside> is a landmark of its own, and a landmark must not stand inside another one.
  const nested = hero.parentElement?.closest('header, section, nav, article, [role="region"]');
  const callout = document.createElement(nested ? 'div' : 'aside');
  callout.className = 'challenge-callout';
  if (!nested) callout.setAttribute('aria-label', 'Student challenge');
  const link = document.createElement('a');
  link.href = '#challenge';
  link.textContent = CALLOUT;
  callout.append(link);
  hero.after(callout);
}

/** Earlier Challenge links in the Crypto Lab catalog used two other names. A shared program opens the panel too. */
function openOldLinks(panel: HTMLElement, reveal: () => void): void {
  if (location.hash === '#student-adversary' || location.hash === '#attack-challenge') {
    history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    reveal();
    panel.scrollIntoView({ block: 'start' });
  } else if (location.hash === '#challenge' || location.hash.startsWith('#share=')) {
    reveal();
    panel.scrollIntoView({ block: 'start' });
  }
}

export function mountScenarioPanel<A>(
  panel: HTMLElement,
  options: ScenarioPanelOptions<A>,
  /** Makes the panel visible first, in a lab with tabs. */
  reveal: () => void = () => {},
): StudentWorkspace {
  const { exercise } = options;
  const student: StudentExercise<A[]> = {
    id: exercise.id,
    label: exercise.label,
    description: exercise.description,
    inputHint: exercise.inputHint,
    apiHint: exercise.apiHint,
    metric: { kind: 'prediction', explanation: exercise.explanation },
    card: exercise.card,
    starter: UNUSED_JAVASCRIPT,
    python: { starter: exercise.starter, apiHint: exercise.apiHint },
    worked: {
      source: UNUSED_JAVASCRIPT,
      pythonSource: exercise.solution,
      title: exercise.solutionTitle,
      prediction: exercise.prediction,
      explanation: exercise.solutionExplanation,
    },
    createGame: exercise.createGame,
  };
  panel.classList.add('student-workspace');
  const workspace = mountStudentWorkspace(panel, {
    exercises: [student],
    kind: 'Predict',
    level: options.level,
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: options.goal,
    intro: options.intro,
    rules: options.rules,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new scenario. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds for one game is stopped, and the next run starts clean.',
    traceHint: 'This shows what your program received and whether its predictions were right. If one was wrong, you also read what really happened.',
    languages: ['python'],
    classroom: { title: 'A classroom experiment', ...options.classroom },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: `${options.lab}-python-kit.zip`, label: 'Download the Python kit' },
    exportFilename: `${options.lab}-challenge.json`,
    onMount: (mounted) => adaptPanel(mounted, options.returnShape),
  });
  placeCallout();
  openOldLinks(panel, reveal);
  // A second click on the callout does not change the address, so there is no hashchange then.
  document.addEventListener('click', (event) => {
    if (event.target instanceof Element && event.target.closest('a[href="#challenge"]')) reveal();
  });
  window.addEventListener('hashchange', () => openOldLinks(panel, reveal));
  return workspace;
}
