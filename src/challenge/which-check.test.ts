import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/attempts.json';
import { CARELESS, createWhichCheckGame, drawScene, readScene, runScene, type Answer, type Scene } from './which-check';

/** Lists of attempts with answers worked out by hand. The Python kit reproduces the same file. */
const byHand = fixture.cases as unknown as { why: string; info: Scene; answers: Answer[] }[];

/** A student's program, written again here from the rules of the game: a list of checks for each login. */
const judge = (info: Scene, looksAtTheCount = true): string[] => {
  const count: Record<string, number> = { original: info.original_count, copy: info.copy_count };
  const logins: Record<number, { challenge: number; origin: string; count: number }> = {};
  let highest = info.server_count;
  const answers: string[] = [];
  for (const one of info.attempts) {
    if (one.action === 'sign' && one.rp_id !== info.expected_rp_id) {
      answers.push('refused');
      continue;
    }
    if (one.action === 'sign') logins[one.attempt] = { challenge: one.server_challenge, origin: one.origin, count: ++count[one.device]! };
    const login = logins[one.action === 'sign' ? one.attempt : one.of_attempt]!;
    const fresh = login.challenge === one.server_challenge;
    const checks: [string, boolean][] = [
      ['challenge', fresh || one.action === 'replay_edited'],
      ['origin', login.origin === info.expected_origin],
      ['signature', fresh],
      ['counter', !looksAtTheCount || login.count > highest],
    ];
    const stopped = checks.find(([, pass]) => !pass);
    if (!stopped) highest = login.count;
    answers.push(stopped ? stopped[0] : 'accepted');
  }
  return answers;
};

describe('Which check Challenge', () => {
  it('reproduces every list that was worked out by hand, with real signatures', async () => {
    expect(byHand).toHaveLength(6);
    for (const { why, info, answers } of byHand) {
      expect((await runScene(info)).map((one) => one.answer), why).toEqual(answers);
      expect(readScene(info), why).toEqual(answers);
    }
  });

  it('gives the program the attempts and nothing about the outcome, and takes only the six words', async () => {
    const { info } = byHand[0]!;
    const game = createWhichCheckGame(info);
    expect(await game.oracles.info!(null)).toEqual(info);
    expect(() => game.parseResult(['accepted', 'rp_id', 'origin', 'origin', 'origin'])).toThrow(/Item 1 of your list is not a known answer\. Each item must be one of "accepted", "refused"/);
    expect(() => game.parseResult(['toString', 'origin', 'origin', 'origin', 'origin'])).toThrow(/Item 0/);
  });

  it('is won in fresh games by following the checks, and never by ignoring the count', async () => {
    for (let trial = 0; trial < 5; trial += 1) {
      const scene = drawScene();
      const game = createWhichCheckGame(scene);
      const info = await game.oracles.info!(null) as unknown as Scene;
      expect(await game.finish(game.parseResult(judge(info)))).toMatchObject({ won: true, title: 'All 8 predictions are right' });
      const careless = createWhichCheckGame(scene);
      const lost = await careless.finish(careless.parseResult(judge(info, false)));
      expect(lost.won).toBe(false);
      expect(lost.detail).toMatch(/^Your program predicted that the server accepts it\. The signed count is \d+ and the last accepted count is \d+, so the counter check stopped it\./);
    }
  });

  it('draws varied lists, and all four careless rules fail every time', () => {
    const lists = new Map<string, number>();
    const seen = new Set<Answer>();
    for (let draw = 0; draw < 1500; draw += 1) {
      const scene = drawScene();
      const right = readScene(scene);
      expect(new Set(right).size).toBeGreaterThanOrEqual(5);
      expect(right).toContain('accepted');
      for (const [reader, belief] of Object.entries(CARELESS)) expect(readScene(scene, belief), reader).not.toEqual(right);
      for (const answer of right) seen.add(answer);
      lists.set(right.join(), (lists.get(right.join()) ?? 0) + 1);
    }
    expect(seen.size).toBe(6);
    // In a count of 12,386 games the most common list came 5 times. Here it may not come near 1 in 100.
    expect(Math.max(...lists.values())).toBeLessThan(15);
  }, 30_000);

  it('says which check stopped each attempt, and with which counts', async () => {
    const whys = (await runScene(byHand[0]!.info)).map((one) => one.why);
    expect(whys).toEqual([
      'The signed count 1 is higher than the last accepted count 0 and every other check passed, so the server accepted it.',
      'The browser was on https://examp1e-login.com, not on https://example.com, so the origin check stopped it.',
      'The login was signed for another challenge than number 3, so the challenge check stopped it.',
      'The passkey belongs to example.com, so the authenticator refused to sign for evil.com.',
      'The signed count is 1 and the last accepted count is 1, so the counter check stopped it.',
    ]);
    expect((await runScene(byHand[3]!.info))[1]!.why).toBe('The challenge was changed after signing, so the signature no longer fits and the signature check stopped it.');
  });
});
