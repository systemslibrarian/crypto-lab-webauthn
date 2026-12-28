/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/which-check.ts';
export const testFile = 'src/challenge';

const frame = 'src/challenge/scenario-game.ts';
const byHand = "reproduces every list that was worked out by hand, with real signatures";

export const mutations = [
  // The win and lose check.
  { name: 'a game with a wrong prediction is won', owner: 'is won only when every prediction is right', file: frame,
    before: 'won: right === cases.length',
    after: 'won: right >= cases.length - 1' },
  { name: 'a wrong prediction counts as right', owner: "is won in fresh games by following the checks, and never by ignoring the count",
    before: "agrees: (prediction, answer) => prediction === answer,",
    after: "agrees: (prediction, answer) => prediction !== answer," },
  // The lab's own outcome.
  { name: "a changed challenge is not written into the replay", owner: byHand,
    before: "if (one.action === 'replay_edited') login =",
    after: "if (one.action === 'replay_edited' && last < 0) login =" },
  { name: "the server compares with the origin of the attempt", owner: byHand,
    before: "expectedOrigin: expected_origin, expectedRpId",
    after: "expectedOrigin: (JSON.parse(login.clientDataJSON) as { origin: string }).origin, expectedRpId" },
  { name: "the copy does not begin with a count of its own", owner: byHand,
    before: "for (let count = 1; count <= copy_count; count += 1)",
    after: "for (let count = 1; count <= original_count; count += 1)" },
];
