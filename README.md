# crypto-lab-webauthn

## What It Is

A faithful model of the WebAuthn / FIDO2 passkey ceremony using **real ECDSA P-256 signatures** via the browser's Web Crypto API. A simulated authenticator generates a credential keypair bound to a relying party (RP), keeps the private key inside itself, and produces signed assertions on demand. A simulated server registers the public credential and verifies each assertion against five contextual checks: a fresh challenge, the origin the browser actually saw, the RP ID hash, the ECDSA signature itself, and a monotonic counter for clone detection. The same engine then drives four attacks — a phishing site, a replayed assertion, a wrong-relying-party request, and a cloned authenticator — so you can watch the specific check each attack trips on. This is **not** the full CBOR/COSE/attestation wire format; it models the *security-relevant logic* of WebAuthn — the parts you'd review in a relying-party verifier — without the byte-level encoding work that production libraries already do.

A WebAuthn assertion signs `authenticatorData || SHA-256(clientDataJSON)`. The browser supplies the credential ID, client data, authenticator data and signature to the relying party. The simulator uses a readable encoding. The real-passkey exercise parses the browser’s binary response. [W3C Web Authentication Level 3, §7.2](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/#sctn-verifying-assertion)

## When to Use It

- **Teaching how passkeys actually log you in** — show the registration vs. authentication ceremonies without hand-waving over the math, because the page is doing real ECDSA P-256.
- **Explaining *why* WebAuthn is phishing-resistant** — the "Phishing site" control signs with a look-alike origin and watches the server's Origin check reject it. That isolates the origin check. Browser RP ID eligibility and the signed RP ID hash are separate parts of the protection.
- **Auditing or building a relying-party verifier** — the five checks (challenge, origin, RP ID hash, signature, counter) are a teaching subset, shown with passing or failing detail. Production assertion verification follows WebAuthn Level 3 §7.2. A non-increasing supported counter is a signal. The demo rejects it as a local policy choice.
- **Comparing passwords vs. passkeys in front of a non-cryptographer audience** — there is a shared-secret table you can point at, plus a working demo of "no secret on the server".
- **Reference: in production, use these** — the platform `navigator.credentials.create` / `.get` APIs and a vetted server library (SimpleWebAuthn, py_webauthn, webauthn4j, fido2-net-lib). Use real attestation when you need it. This page is for learning.
- **Do NOT use this demo's JSON authData / clientData encoding for anything** — it stands in for CBOR-encoded WebAuthn structures so the security logic is readable. The cryptography is real; the encoding is not.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-webauthn](https://systemslibrarian.github.io/crypto-lab-webauthn/)**

The page is built around a single register-then-authenticate flow followed by four attacks. **Create passkey** generates a fresh ECDSA P-256 keypair on the simulated authenticator and registers the public half with the simulated server. **Authenticate** issues a new challenge, signs `rpIdHash ‖ flags ‖ counter ‖ SHA-256(clientDataJSON)`, where the client data holds the challenge and the origin, and prints every server-side check with a pass/fail badge plus the verifier context (expectedChallenge, expectedOrigin, expectedRpId). The **Break it** controls re-run the ceremony four ways: **Phishing site** signs with `https://examp1e-login.com` while the server still expects `https://example.com` — the Origin check fails. **Replay** captures a valid assertion, verifies it once successfully, then verifies the same assertion against a fresh challenge — the Challenge check fails. **Wrong relying party** asks the authenticator for an assertion for `evil.com` — the authenticator itself refuses, and the server never sees a signature. **Cloned authenticator** uses an assumed copy of the simulator credential with a stale local counter; that copy genuinely signs its own count for a fresh challenge, and the Counter check fails. This assumes possession of the same private credential, not hardware key extraction. A copy without previous accepted counter history, or one with an increasing counter, cannot be identified from the counter alone. A reset baseline button always restores a clean authentication so you can try the next attack.

Below the simulator, **Try it with a real passkey** calls the actual `navigator.credentials.create` / `.get`. It decodes the CBOR `attestationObject`, parses the binary `authData`, converts the COSE EC2 key to a JWK, converts the ASN.1 DER signature to raw `r‖s`, and then re-runs the same relying-party checks the simulator teaches — ceremony type, challenge, origin, RP ID hash, credential ID, ECDSA signature, and the UP flag — printing each one with its own pass/fail. The verdict badge is the AND of those checks, not the signature alone. The demo requests `attestation: 'none'`. Under [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/) §5.1.3, the none format has an empty statement, and self-attestation may be returned instead. Neither establishes independent authenticator provenance. The panel prints the AAGUID it received. Two zero counters provide no counter evidence. The top-level same-origin demo omits embedded-origin policy and extension-output processing (§7.2) and registration attestation trust policy (§7.1).

## Challenge: Which Check Stops It?

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-webauthn/#challenge) lets students write and run Python in the page. It has one exercise, at intermediate level.

| The program receives | It must return |
| --- | --- |
| the expected origin and RP ID, the counts of the server, the real passkey and the copy, and eight login attempts in order | a list of eight words: `accepted`, `refused`, `challenge`, `origin`, `signature` or `counter` |

A game is won only when all answers agree with the lab. The lab computes no outcome before it has the answers. It then plays the attempts in order: the simulated authenticator really signs, and the simulated server runs its checks and remembers the last count that it accepted.

| Program | Predicted wins | Why |
| --- | --- | --- |
| The worked solution | every game | It follows the counts of both devices and does the checks in the order of the server. |
| The starter, which answers `accepted` for everything | none | No word is right more than three times in a game. |
| A program that ignores the counts | none | In every game the counter check stops at least one attempt. |
| The best fixed list of words | fewer than 1 in 1,000 | At least five of the six words appear. In 12,386 games, the most common list came five times. |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. The result is about the teaching server of this page, which rejects every count that does not go up. The standard leaves that decision to each server.

The rules of the game are in `src/challenge/which-check.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `webauthn-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else. Python's standard library has no signatures, so the kit has a small Schnorr signature of its own. Its source is in [`python/`](python/), with its own [README](python/README.md).

## What Can Go Wrong

- Skipping the origin or RP ID check defeats phishing resistance — a look-alike origin must be rejected, which is the whole point of WebAuthn.
- Failing to validate a fresh, server-issued challenge allows a captured assertion to be replayed.
- When either the stored or returned signature counter is nonzero, a value that fails to advance is a potential cloning signal. Two zero counts supply no counter evidence. The relying party decides how to handle a warning.
- Trusting client-supplied values (origin, challenge) instead of comparing them against server-side expectations breaks the entire model.
- Hand-rolling CBOR/COSE and attestation parsing is error-prone; production verifiers should use vetted libraries (this demo deliberately models only the security logic, not the wire format).

## Real-World Usage

- Passkeys and FIDO2/WebAuthn power passwordless, phishing-resistant login across major browsers and platforms (Apple, Google, Microsoft).
- Hardware security keys (such as YubiKeys) use the same ceremony as a second factor in enterprise and consumer accounts.
- Relying-party web apps implement these checks via libraries like SimpleWebAuthn, py_webauthn, webauthn4j, and fido2-net-lib.
- "No shared secret on the server" reduces the blast radius of a database breach compared with stored passwords.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-webauthn
cd crypto-lab-webauthn
npm install
npm run dev
```

## Tests

The security-critical engine has a fast, isolated unit suite (`test/engine.test.ts`, run with `npm test` via Vitest) that asserts the pure ceremony logic directly — no browser required:

- **Known-answer tests**: a NIST CAVP FIPS 180-4 SHA-256 byte vector routed through the ceremony's production hash helper, the SHA-256 RP-ID digest, and a frozen ECDSA P-256 verification vector, so a change in the underlying primitives is caught immediately.
- **Happy path**: register → authenticate → verify passes all five checks, the stored credential carries only a public JWK (no private scalar `d`), and the counter increases per assertion.
- **The four attacks**: phishing trips Origin, replay trips Challenge, a wrong-RP request is refused by the authenticator, and a clone trips Counter — each on exactly the right check.
- **Signed-data binding**: the simulator parses the readable `rpIdHash|flags|signCount` encoding once, requires a canonical hash/flags byte/uint32 count, and drives RP, counter, UP/UV policy and accepted state from those signed fields. Inconsistent unsigned display duplicates are explicitly rejected; they never override the authenticated values. A genuinely signed stale count fails the counter policy while retaining a valid signature. Changing signed bytes breaks the signature, while changing only duplicate metadata fails consistency. Malformed but genuinely signed encodings remain invalid assertions.
- **Forgery rejection**: a flipped signature bit, a forged origin, and a substituted public key all fail signature verification; the simulator rejects repeated nonzero counts under its local policy. The live verifier accepts two zero counts as unavailable counter evidence.
- **UP/UV policy** and **discoverable-credential** lookup gates.

A second suite (`test/live.test.ts`) covers the real-WebAuthn path in `src/live.ts` without needing an authenticator attached, by constructing the wire bytes directly: `authData` is built to the §6.1 layout and parsed back, asserting the rpIdHash, the big-endian `signCount`, each flag bit position (UP=0, UV=2, BE=3, BS=4, AT=6, ED=7), and that the AAGUID is read out of *attested credential data* rather than an attestation statement; the DER→raw conversion is asserted to left-pad short integers and strip DER's high-bit sign byte; COSE→JWK is asserted to refuse a non-EC2 key rather than emit a bogus one; and each relying-party check is falsified one at a time — a stale challenge, a look-alike origin, and a `webauthn.create` response replayed as a login each trip *exactly* the corresponding row and leave the others passing.

The live suite also calls the actual `getLiveAssertion()` orchestrator through a controlled credential-provider stub with genuinely signed ECDSA wire bytes. Rejected challenge/origin/type/RP-hash/credential-ID/signature/UP or malformed-client-data checks leave the stored counter unchanged, so a rejected high count cannot poison a later valid assertion. Equal/decreasing counts stay rejected, all-zero unsupported counters remain explicitly unavailable for clone detection, and truncated/cancelled/null responses preserve state. Counter persistence happens only after complete acceptance, following [WebAuthn assertion verification state-update ordering](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion). These are reproducible fixtures, not hardware/passkey-ceremony or attestation-trust verification.

The build (`npm run build`), a WCAG A/AA accessibility gate (`npm run test:a11y`, axe-core, configured dark desktop/380px states), and a real-browser end-to-end walkthrough (`npm run test:e2e`) round out the checks.

The Challenge adds:

- 11 unit tests: scenarios worked out by hand and run with the lab's own code, the win and lose check, fresh scenarios, and every refused answer.
- 15 tests of the Python kit, which run with `npm test` and need only Python 3.10 or newer.
- 13 browser tests that run real Python in the page, with an axe check of the finished panel at three widths.
- `npm run test:challenge-mutations`, which makes 5 deliberate mistakes in the rules, one at a time, and requires a named test to fail for each. The record is `mutation-evidence-challenge.json`.

## WebAuthn Level 3 backup-state consistency

The real-response path checks the allowed BE/BS combinations during registration and assertion verification, following the [25 August 2026 W3C Recommendation](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/) (§7.1 step 17, §7.2 step 18). BE=0/BS=1 is rejected even when the assertion’s ECDSA signature verifies. Rejected responses do not replace an accepted credential or advance its counter/backup state. BE=1 permits legitimate BS transitions; this demo does not apply a backup-based business policy or infer an assurance level from these flags. It remains a teaching verifier without attestation validation.

### Synthetic account recovery

The account-recovery exercise separates passkey revocation, session logout, recovery-route removal and password reset. Each action changes fictional state only; a trusted passkey remains available. Retained inventory evidence and attempted intruder re-entry make incomplete remediation visible. This is an explicitly invented policy, not provider guidance. Inspired by [Daffalla et al., USENIX Security 2026](https://www.usenix.org/conference/usenixsecurity26/presentation/daffalla), a 31-participant qualitative study; no universal rates are inferred. Unit and browser tests cover remaining access and complete remediation.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **WebAuthn Level 3.** Tim Cappalli, Akshay Kumar, Emil Lundberg, Matthew Miller, Pascoe, Nina Satragno (eds.). Web Authentication: An API for accessing Public Key Credentials Level 3. W3C Recommendation, 25 August 2026. [W3C Recommendation](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/). The browser API and relying-party ceremony specification, including registration and assertion verification.
- **Original security-key paper.** Juan Lang, Alexei Czeskis, Dirk Balfanz, Marius Schilder, Sampath Srinivas. Security Keys: Practical Cryptographic Second Factors for the Modern Web. Financial Cryptography and Data Security, Springer LNCS, 2017, pp. 422–440. [doi:10.1007/978-3-662-54970-4_25](https://doi.org/10.1007/978-3-662-54970-4_25). Presents security keys, hardware tokens designed as practical cryptographic second factors for web login; hardware security keys such as YubiKeys use the ceremony this lab models as a second factor.
- **FIDO2 deployments under compromised clients.** Dhruv Kuchhal, Muhammad Saad, Adam Oest, Frank Li. Evaluating the Security Posture of Real-World FIDO2 Deployments. ACM SIGSAC Conference on Computer and Communications Security (CCS), 2023, pp. 2381–2395. [doi:10.1145/3576915.3623063](https://doi.org/10.1145/3576915.3623063). Systematizes the threats to FIDO2 deployments when client-side components are not benign, as with malware, and measures the server-side and client-side posture of deployments across the Tranco Top 1K websites, finding weak configurations and mitigations with critical shortcomings or minimal adoption. This lab’s origin check relies on the origin that the browser records in clientDataJSON.
- **SHA-256.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). The hash standard for the relying-party identifier and client-data hashes.
- **COSE key representation.** J. Schaad. CBOR Object Signing and Encryption (COSE): Structures and Process. RFC 9052, RFC Editor, 2022. [doi:10.17487/RFC9052](https://doi.org/10.17487/RFC9052). Defines the CBOR key-map representation read by the real-passkey panel. WebAuthn defines its own assertion signing input; it does not use a COSE_Sign message here.
- **COSE ES256 and EC2 profile.** J. Schaad. CBOR Object Signing and Encryption (COSE): Initial Algorithms. RFC 9053, RFC Editor, 2022. [doi:10.17487/RFC9053](https://doi.org/10.17487/RFC9053). Defines the ES256 identifier and EC2/P-256 key profile used by the real-passkey panel. The RFC Editor status page lists subsequent updates.
- **ECDSA signature standard.** National Institute of Standards and Technology (US). Digital Signature Standard (DSS). FIPS 186-5, NIST, 2023. [doi:10.6028/NIST.FIPS.186-5](https://doi.org/10.6028/NIST.FIPS.186-5). The ECDSA specification behind the browser’s P-256 signing and verification operations. The official publication page also provides potential updates.
- **Side-channel cloning of a security key.** Thomas Roche. EUCLEAK Side-Channel Attack on the YubiKey 5 Series (Revealing and Breaking Infineon ECDSA Implementation on the Way). IEEE Symposium on Security and Privacy (S&P), 2025, pp. 4026–4043. [doi:10.1109/sp61157.2025.00219](https://doi.org/10.1109/sp61157.2025.00219). Shows how an attacker with physical access can obtain the private credential that the Cloned authenticator attack assumes: a non-constant-time modular inversion in Infineon’s ECDSA library lets a few minutes of local electromagnetic measurements extract the secret key of a YubiKey 5 and create a clone of the FIDO device.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [SSH Handshake](https://systemslibrarian.github.io/crypto-lab-ssh-handshake/)
- [OPAQUE Gate](https://systemslibrarian.github.io/crypto-lab-opaque-gate/)
- [Kerberos v5](https://systemslibrarian.github.io/crypto-lab-kerberos/)
- [PKI Chain](https://systemslibrarian.github.io/crypto-lab-pki-chain/)
- [ECDSA Forge](https://systemslibrarian.github.io/crypto-lab-ecdsa-forge/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
