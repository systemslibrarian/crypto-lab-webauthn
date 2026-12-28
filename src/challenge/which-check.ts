/**
 * Challenge game: which check stops each login attempt?
 *
 * One user has one passkey, and an attacker has a copy of it. A server receives eight attempts in a
 * row: normal logins, phishing, replays, requests for another site, and logins by the copy. The
 * student predicts what happens to each one. Then the lab's own authenticator signs, and the lab's
 * own relying party checks.
 */
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import { Authenticator, RelyingParty, randomChallenge, type Assertion } from '../engine';
import { createScenarioGame, pick, randomBelow, type Outcome, type ScenarioRules } from './scenario-game';

const ATTEMPTS = 8;
const ORIGIN = 'https://example.com';
const RP_ID = 'example.com';

const WORDS = {
  accepted: 'that the server accepts it',
  refused: 'that the authenticator refuses to sign',
  challenge: 'that the challenge check stops it',
  origin: 'that the origin check stops it',
  signature: 'that the signature check stops it',
  counter: 'that the counter check stops it',
} as const;
export type Answer = keyof typeof WORDS;
const isAnswer = (item: unknown): item is Answer => typeof item === 'string' && Object.hasOwn(WORDS, item);
const SHAPE = `one of ${Object.keys(WORDS).map((word) => `"${word}"`).join(', ')}.`;

export type Attempt = { attempt: number; server_challenge: number } & (
  | { action: 'sign'; device: 'original' | 'copy'; origin: string; rp_id: string }
  | { action: 'replay' | 'replay_edited'; of_attempt: number }
);
export type Scene = {
  expected_origin: string;
  expected_rp_id: string;
  server_count: number;
  original_count: number;
  copy_count: number;
  attempts: Attempt[];
};

export const rules: ScenarioRules<Answer> = {
  exercise: 'which-check',
  noun: 'login attempt',
  shape: SHAPE,
  read(item, place) {
    if (!isAnswer(item)) throw new Error(`Item ${place} of your list is not a known answer. Each item must be ${SHAPE}`);
    return item;
  },
  agrees: (prediction, answer) => prediction === answer,
  say: (prediction) => WORDS[prediction],
  toWire: (value) => value,
};

/* ---------- The answers on paper ---------- */

/** What a careless reader believes. The right reader believes none of it. */
export const CARELESS = {
  aReplayAlwaysFailsTheChallenge: 'replay',
  theCountsDoNotMatter: 'counts',
  aCopyIsAlwaysCaught: 'copy',
  aSimilarOriginIsGood: 'origin',
} as const;
type Belief = (typeof CARELESS)[keyof typeof CARELESS];

/** Follow the attempts in order. Each check comes in the order of the server. */
export function readScene({ expected_origin, expected_rp_id, server_count, original_count, copy_count, attempts }: Scene, belief?: Belief): Answer[] {
  const counts = { original: original_count, copy: copy_count };
  const signed = new Map<number, { challenge: number; origin: string; device: 'original' | 'copy'; count: number }>();
  let last = server_count;
  return attempts.map((one): Answer => {
    if (one.action === 'sign') {
      if (one.rp_id !== expected_rp_id) return 'refused';
      counts[one.device] += 1;
      signed.set(one.attempt, { challenge: one.server_challenge, origin: one.origin, device: one.device, count: counts[one.device] });
    }
    const login = signed.get(one.action === 'sign' ? one.attempt : one.of_attempt)!;
    const sameChallenge = login.challenge === one.server_challenge;
    if (one.action !== 'replay_edited' && !sameChallenge) return 'challenge';
    if (one.action === 'replay' && belief === 'replay') return 'challenge';
    if (login.origin !== expected_origin && !(belief === 'origin' && login.origin.includes(expected_rp_id))) return 'origin';
    if (!sameChallenge) return 'signature';
    if (belief === 'copy' && login.device === 'copy') return 'counter';
    if (login.count <= last && belief !== 'counts') return 'counter';
    last = login.count;
    return 'accepted';
  });
}

/* ---------- Drawing a scenario ---------- */

/** The page of the browser, and the RP ID that this page asks for. */
const PAGES: readonly (readonly [string, string])[] = [
  ...Array.from({ length: 9 }, () => [ORIGIN, RP_ID] as const),
  ['https://examp1e-login.com', RP_ID],
  ['http://example.com', RP_ID],
  ['https://login.example.com', RP_ID],
  ['https://evil.com', 'evil.com'],
  ['https://examp1e-login.com', 'examp1e-login.com'],
];

function drawCandidate(): Scene {
  const start = 3 + randomBelow(4);
  const signed: { attempt: number; challenge: number }[] = [];
  let newest = 0;
  const attempts = Array.from({ length: ATTEMPTS }, (_, place): Attempt => {
    const attempt = place + 1;
    newest += 1;
    const kind = randomBelow(10);
    if (signed.length > 0 && kind < 4) {
      const old = pick(signed);
      if (kind >= 2) return { attempt, action: 'replay_edited', server_challenge: newest, of_attempt: old.attempt };
      if (randomBelow(2) === 0) return { attempt, action: 'replay', server_challenge: newest, of_attempt: old.attempt };
      newest -= 1; // a faulty server that gives out an old challenge again
      return { attempt, action: 'replay', server_challenge: old.challenge, of_attempt: old.attempt };
    }
    const [origin, rp_id] = pick(PAGES);
    if (rp_id === RP_ID) signed.push({ attempt, challenge: newest });
    return { attempt, action: 'sign', server_challenge: newest, device: pick(['original', 'original', 'copy'] as const), origin, rp_id };
  });
  return { expected_origin: ORIGIN, expected_rp_id: RP_ID, server_count: start, original_count: start, copy_count: randomBelow(start + 4), attempts };
}

/** At least five of the six words appear, none more than three times, and every careless reader is wrong somewhere. */
export function drawScene(): Scene {
  for (;;) {
    const scene = drawCandidate();
    const right = readScene(scene);
    const different = new Set(right);
    if (different.size < 5 || !different.has('accepted')) continue;
    if ([...different].some((word) => right.filter((answer) => answer === word).length > 3)) continue;
    if (Object.values(CARELESS).some((belief) => readScene(scene, belief).join() === right.join())) continue;
    return scene;
  }
}

/* ---------- Running it ---------- */

const CHECK: Readonly<Record<string, Answer>> = {
  'Challenge match': 'challenge',
  'Origin match': 'origin',
  'Signature valid': 'signature',
  'Counter increasing': 'counter',
};

/** Play the attempts in order, with real signatures and a server that remembers the last count. */
export async function runScene(scene: Scene): Promise<Outcome<Answer>[]> {
  const { expected_origin, expected_rp_id, server_count, original_count, copy_count, attempts } = scene;
  const original = new Authenticator();
  const server = new RelyingParty();
  const credential = await original.makeCredential(expected_rp_id);
  const id = credential.credentialId;
  server.register(credential);
  const devices = { original, copy: original.cloneCredentialForTeaching(id) };
  const verify = (login: Assertion, expectedChallenge: string) =>
    server.verifyAssertion(login, { expectedChallenge, expectedOrigin: expected_origin, expectedRpId: expected_rp_id });

  // Bring both devices and the server to the counts that the scenario begins with.
  for (let count = 1; count <= copy_count; count += 1) await devices.copy.getAssertion(id, randomChallenge(), expected_origin, expected_rp_id);
  for (let count = 1; count <= original_count; count += 1) {
    const challenge = randomChallenge();
    const login = await original.getAssertion(id, challenge, expected_origin, expected_rp_id);
    if (count === server_count && ('error' in login || !(await verify(login, challenge)).ok)) throw new Error('The lab could not prepare the passkey. Run again.');
  }

  let last = server_count;
  const challenges = new Map<number, string>();
  const signed = new Map<number, Assertion>();
  const outcomes: Outcome<Answer>[] = [];
  for (const one of attempts) {
    const challenge = challenges.get(one.server_challenge) ?? randomChallenge();
    challenges.set(one.server_challenge, challenge);
    let login: Assertion;
    if (one.action === 'sign') {
      const made = await devices[one.device].getAssertion(id, challenge, one.origin, one.rp_id);
      if ('error' in made) {
        outcomes.push({ answer: 'refused', why: `The passkey belongs to ${expected_rp_id}, so the authenticator refused to sign for ${one.rp_id}.` });
        continue;
      }
      login = made;
      signed.set(one.attempt, made);
    } else {
      login = signed.get(one.of_attempt)!;
      // The attacker writes the challenge of this attempt into the copied login.
      if (one.action === 'replay_edited') login = { ...login, clientDataJSON: JSON.stringify({ ...JSON.parse(login.clientDataJSON), challenge }) };
    }
    const result = await verify(login, challenge);
    const failed = result.checks.find((check) => !check.pass);
    const answer = result.ok ? 'accepted' : CHECK[failed!.label];
    if (!answer) throw new Error(`The server stopped at a check that is not part of this game: ${failed!.label}.`);
    outcomes.push({ answer, why: explain(answer, one, login), evidence: { signed_count: login.signCount, last_accepted_count: last } });
    if (result.ok) last = login.signCount;
  }
  return outcomes;

  function explain(answer: Answer, one: Attempt, login: Assertion): string {
    if (answer === 'challenge') return `The login was signed for another challenge than number ${one.server_challenge}, so the challenge check stopped it.`;
    if (answer === 'origin') return `The browser was on ${(JSON.parse(login.clientDataJSON) as { origin: string }).origin}, not on ${expected_origin}, so the origin check stopped it.`;
    if (answer === 'signature') return 'The challenge was changed after signing, so the signature no longer fits and the signature check stopped it.';
    if (answer === 'counter') return `The signed count is ${login.signCount} and the last accepted count is ${last}, so the counter check stopped it.`;
    return `The signed count ${login.signCount} is higher than the last accepted count ${last} and every other check passed, so the server accepted it.`;
  }
}

/** One fresh game for the browser Challenge. */
export function createWhichCheckGame(scene: Scene = drawScene()): StudentGame<Answer[]> {
  return createScenarioGame(rules, {
    info: structuredClone(scene),
    names: scene.attempts.map((one) => `attempt ${one.attempt}`),
    run: () => runScene(scene),
  });
}
