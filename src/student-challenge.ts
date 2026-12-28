import starter from '../python/starters/which_check.py?raw';
import solution from '../python/solutions/which_check.py?raw';
import { mountScenarioPanel } from './challenge/panel';
import { createWhichCheckGame } from './challenge/which-check';

export function mountWebauthnChallenge(panel: HTMLElement): void {
  mountScenarioPanel(panel, {
    lab: 'webauthn',
    level: 'Intermediate',
    goal: 'Predict what happens to eight login attempts in a row, and which check stops each attack.',
    intro:
      'In the exhibit above, each attack ran alone and always met the same check. A real server sees many logins, one after the other, and what happened before changes what comes next. Here every game mixes normal logins with phishing, replays, a wrong relying party and a copied passkey. You write the rule that names the outcome of every attempt, and then the lab signs and checks them all with real signatures.',
    rules:
      'Every game is a new list of 8 attempts. At least five of the six words appear, and no word appears more than three times. You win a game when all 8 words are right. In our test of more than 12,000 games, no list of answers came more often than 1 time in 1000, so guessing almost never wins. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.',
    exercise: {
      id: 'which-check',
      label: 'Which check stops it?',
      description:
        'One user has one passkey, and an attacker has a copy of it. The server receives eight login attempts in order. Your program must decide for each attempt whether the server accepts it, whether the authenticator refuses to sign, or which check of the server fails first.',
      inputHint:
        'Return a list of 8 words, one for each attempt: "accepted", "refused", "challenge", "origin", "signature" or "counter".',
      apiHint:
        'def predict(scenario) -> list[str]. Call scenario.info() with nothing between the parentheses. It returns a dictionary with "expected_origin", "expected_rp_id", the three counts "server_count", "original_count" and "copy_count" before the first attempt, and "attempts". Each attempt has "attempt", its number, "server_challenge", the number of the challenge that the server expects now, and "action". For "sign" it also has "device" ("original" or "copy"), "origin" and "rp_id". For "replay" and "replay_edited" it has "of_attempt", the attempt whose login is sent again.',
      explanation:
        'The success rate is the percentage of fresh lists of attempts for which all your words were right. The result is about the teaching server of this lab, which rejects every count that does not go up. The standard leaves that decision to each server, and some passkeys always report the count 0.',
      card: {
        construction:
          'The authenticator signs only for the RP ID of its passkey. Otherwise it refuses, and nothing is sent. Each time it signs, its count goes up by 1, and the signed data contains the challenge, the origin and the new count. The real passkey and the copy count separately.',
        game: 'The server checks the challenge, then the origin, then the signature, then the count, and it stops at the first check that fails. The origin must be exactly the expected one. The count must be higher than the last count that the server accepted. Only an accepted login changes that number. A "replay" sends an earlier login again without a change. A "replay_edited" login is the same, but the attacker has written the new challenge into it.',
        budget: 'Reading the scenario is free, and you may do it up to 8 times. You get one list of answers per game.',
        predict:
          'The attacker’s copy of the passkey signs a perfect login. Before you run anything, decide what the server needs to know to notice the copy, and whether it can also stop the wrong device.',
        notes: [
          'The count of a passkey also goes up when the server rejects the login.',
          'Some servers in this game are faulty and give out the same challenge twice. Compare the challenge numbers.',
          'The server also checks the RP ID hash, but here an authenticator never signs for a wrong RP ID, so this check never fails first. A real browser would also stop a page on another domain from asking for this RP ID. The lab leaves that step out, so that you can see the origin check.',
        ],
        links: [
          { href: 'https://www.w3.org/TR/2026/REC-webauthn-3-20260825/', label: 'WebAuthn Level 3' },
          { href: 'https://doi.org/10.1109/sp61157.2025.00219', label: 'EUCLEAK: how a hardware security key was copied' },
        ],
      },
      starter,
      solution,
      solutionTitle: 'Follow the counts and do the checks in order.',
      prediction: 'Every fresh game is won: 100% success.',
      solutionExplanation:
        'The program keeps three numbers: the count of the real passkey, the count of the copy, and the last count that the server accepted. For a new login it first asks whether the authenticator signs at all. Then it raises the count of that device and remembers what was signed. For a replay it takes the old login back out. After that it goes through the checks in the order of the server, and the first one that fails is the answer. An old login fails because its challenge is old, not because the server recognises it. If the server repeats a challenge, only the count is left to stop the replay. The count also finds a copied passkey, but only when the copy is behind. If the copy is ahead, the server accepts it, and later it rejects the real passkey.',
      createGame: () => createWhichCheckGame(),
    },
    returnShape:
      'In this lab, <code>predict(scenario)</code> returns a list of 8 words, for example <code>return ["accepted", "origin", "challenge", "refused", "accepted", "counter", "signature", "origin"]</code>.',
    classroom: {
      steps: [
        'Run the starter without changing it. Take one list of attempts and mark the ones that the authenticator refuses to sign.',
        'Make a table with the count of the real passkey, the count of the copy and the last accepted count after every attempt. Write down your eight words.',
        'Finish the program and compare your measured success with your prediction.',
        'Change the solution so that a login by the copy always gives "counter". Find an attempt that it gets wrong and explain it with your table.',
        'Suppose that every passkey always reports the count 0. Say which attacks the server can still stop and which one it cannot.',
      ],
      handIn: 'Hand in your program, your table, the exported results and your answers to the last two steps.',
    },
  });
}
