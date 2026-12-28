# WebAuthn Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-webauthn/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/which_check.py` and read it. It prints the eight login attempts.
2. Run it. It says that every login is accepted, so it wins no games yet.

   ```sh
   python3 run_game.py starters/which_check.py
   ```

3. Decide for each attempt what happens to it.

On Windows, type `py` instead of `python3`.

## The exercise

One user has one passkey, and somebody else has a copy of it. A server receives eight login attempts, one
after the other. Some are normal logins and some are attacks. What happens to each attempt?

`scenario.info()` returns a dictionary:

| Name | Value |
| --- | --- |
| `expected_origin` | the only origin that the server accepts |
| `expected_rp_id` | the RP ID that the passkey belongs to |
| `server_count` | the last count that the server accepted before attempt 1 |
| `original_count` | how many signatures the real passkey has made before attempt 1 |
| `copy_count` | the count in the copied passkey before attempt 1 |
| `attempts` | the list of the eight attempts, in order |

Each attempt is a dictionary with `attempt`, its number, `server_challenge`, the number of the challenge
that the server expects now, and `action`:

| Action | What happens |
| --- | --- |
| `sign` | A passkey is asked for a new login. `device` is `original` or `copy`, `origin` is the page in the browser, and `rp_id` is the RP ID that the page asks for. The login is for the challenge of this attempt. |
| `replay` | An attacker sends the login from attempt `of_attempt` again, without a change. |
| `replay_edited` | The same, but the attacker first writes the challenge of this attempt into it. |

The rules are the rules of the page:

- A passkey refuses to sign for another RP ID than its own. Then nothing is signed and nothing is sent.
- Each time a passkey signs, its count goes up by 1 and the new count is part of the signed data. This also
  happens if the server later rejects the login. The two devices do not know each other's count.
- The server checks the challenge, then the origin, then the signature, then the count. The origin must be
  exactly the expected one. The count must be higher than the last count that the server accepted.
- Only an accepted login changes the server's count.

`predict(scenario)` must return a list of eight words, one for each attempt: `accepted`, `refused` if the
passkey does not sign, or the first check that fails: `challenge`, `origin`, `signature` or `counter`.

You win a game when all eight words are right. In every game at least five of the six words appear, and
no word appears more than three times. You may call `scenario.info()` up to 8 times per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario.
The private key stays in the other process, and the logins are signed and checked only after your answer
is in. Your program may use 4 seconds for each game. An error, a broken rule or more time than that ends
the whole run, and the stopped game is not a win and not a loss.

## One difference from the page

The page signs with ECDSA P-256. Python has no signatures of its own, so this kit has a small Schnorr
signature in a 768-bit group. A signature still verifies only under the key that made it and only for the
exact data that was signed, so the right answers are the same. The group is far too small for real use.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the login attempts, the passkeys and the server.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, the separate process and small helper functions. You do not need
  to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it for real logins. Real systems should
use a maintained and reviewed library.
