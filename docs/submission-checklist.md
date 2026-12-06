# Submission checklist

## Read the scoring rules first

The skill page is explicit, so use it rather than guessing:

- The score is calibrated **0–100** and is never a bare "verified".
- A **live demonstration can reach 100**.
- **Work samples top out at 70.**
- **Vouches top out at 60.**
- A **second kind of evidence is worth more than a third of the first**.
- **One challenge attempt per skill per 24 hours.**

Implication: the proof pack gets you to at most 70. To go higher, add a vouch
and/or take the live challenge — but do not burn the once-a-day attempt before
you have rehearsed. Sequence: **proof → vouch → challenge**.

## Step 0 — 30 minutes of prep

- [ ] Work through `docs/make-it-yours.md`; do not publish code you cannot explain.
- [ ] Run the demo and the tests on a clean clone, exactly as a reviewer would.
- [ ] Fix anything that does not run. A broken link is worse than no proof.
- [ ] Read `PROOF.md` once aloud; cut anything you cannot defend in an interview.

## Step 1 — publish the repository

Publish the whole `insideone-proof/` folder (it contains the docs and the code),
not just the code.

```powershell
cd "C:\Users\OnlineHacks\Documents\Default Project\insideone-proof"
git init
git add .
git status --short
git commit -m "Document signing workflow proof: PKI, ordered envelopes, verification"
git branch -M main
```

Create an **empty** public repository named `insideone-signing-proof` at
`https://github.com/new` (no README, no .gitignore), then:

```powershell
git remote add origin https://github.com/Yardie-World/insideone-signing-proof.git
git push -u origin main
```

This creates `https://github.com/Yardie-World/insideone-signing-proof`, which is
the link already used in `PROOF.md`. If you pick a different repository name,
change it in `PROOF.md`, `README.md` and `docs/vouch-request.md`.

If `git push` says **"Repository not found"**, the repo does not exist yet (or
the owner/name differs). Create it at `https://github.com/new`, then push again.
If it says **"rejected"**, you created it with a README: `git pull --rebase
origin main` and push again.

Before pushing:

- [ ] `.venv/` is not committed (nested `.gitignore` covers it).
- [ ] No `*.key.pem` files are committed. The demo regenerates them. If a key
      file is already tracked, remove it with `git rm --cached`.
- [ ] `signing-workflow/OUTPUT.txt` **is** committed — it is the fast path for a
      reviewer who will not run anything.
- [ ] Repository description: "Multi-party document signing on a two-tier PKI —
      work sample".
- [ ] Open the repo in a private window to confirm the public view.

## Step 2 — drop the proof

- [ ] Skill field: `Document Signing Workflows` (exact). Do not use
      "Signatures" — it was rejected as a concept.
- [ ] Title: `Ordered multi-party document signing on a two-tier PKI`.
- [ ] Description: the "Standard description" from `PROOF.md`.
- [ ] Link: `https://github.com/Yardie-World/insideone-signing-proof`.
- [ ] Put `https://github.com/Yardie-World` in a separate portfolio/website
      field, not in the proof link.
- [ ] Mention PKI explicitly in the description so the secondary skill is
      visible without mislabelling the primary field.
- [ ] Do not upload real client documents, real IDs, or anything containing
      personal data. Everything here is synthetic.

## Step 3 — request a vouch

Use `docs/vouch-request.md`. Pick someone who actually saw you do the work —
a manager, a senior engineer, a client, or a maintainer you contributed to.
Ask for one specific paragraph, not a generic "great developer" note. Give them
the repo link and three things to look at so the vouch is concrete.

Send it only after the repo is public. A voucher who cannot open the link will
not vouch.

## Step 4 — take the challenge (when ready)

The challenge is the only path to 100 and it resets every 24 hours, so prepare
before spending the attempt:

- [ ] Rehearse explaining the signing flow in 90 seconds, without notes.
- [ ] Be ready for live questions on: chain validation, EKU vs key usage,
      CRL vs OCSP, timestamping, idempotency, key custody, PAdES vs CAdES.
      `docs/interview-notes.md` has answers.
- [ ] Have the demo open and already run once (artifacts present) so nothing
      depends on install time during the call.
- [ ] Test camera, mic, screen share, and the platform's tab before the slot.

## Do not

- Do not relabel the skill as "Signatures" again; the page told you it is not
  testable.
- Do not claim client or production use for this demo. Say "reference
  implementation built for this submission" — the honesty is part of the proof.
- Do not paste a 4,000-word essay into the form. The form gets the short
  description; the repo carries the depth.
- Do not commit private keys, even demo ones. It reads as a security hygiene
  problem, which is fatal for a PKI role.

## After submitting

- [ ] Save a PDF/screenshot of the submitted page (score, timestamp, skill).
- [ ] Note the next challenge window if you plan a second attempt.
- [ ] Keep the repo unchanged until the process ends; reviewers dislike a moving
      target, and a changed commit invalidates the link you gave.
