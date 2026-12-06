# Make it yours before you submit

You said the process wants **your own work**. That is the right instinct, and it
changes how you should use this pack: treat it as a draft you must own, not as
something to forward.

The platform pairs a work sample with a **live challenge**, where someone can ask
you to explain or change what you submitted. A proof you cannot defend scores
worse than a smaller proof you can. So spend an evening making this genuinely
yours before you publish it.

## 1. Run it yourself, end to end

```powershell
cd insideone-proof\signing-workflow
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m signing_workflow demo
python -m unittest discover -s tests -v
```

Do not skip this because the output file exists. You need to have seen it fail
and pass on your machine.

## 2. Read the four files that carry the design

In this order, about 20 minutes each:

1. `signing_workflow/ca.py` — what goes into each certificate and why.
2. `signing_workflow/signing.py` — canonical manifest and what is signed.
3. `signing_workflow/verify.py` — the checks, and what each failure means.
4. `signing_workflow/workflow.py` — order, identity, idempotency, decline.

If you cannot explain one of them without the code in front of you, read it
again. That is the whole interview.

## 3. Change something real

A repo that is obviously untouched is still a submission; a repo with your
decisions in it is your work. Pick two or three:

- Put your name in the certificate organisation string in `ca.py`
  (`ORGANIZATION = "John Macharia Mwangi — work sample"`) and regenerate.
- Add a `decline`-then-`void` flow, or an expiry timestamp on the envelope.
- Add a tiny read-only HTTP endpoint (`GET /envelopes/{id}`) and a test.
- Add a `verify` CLI subcommand that takes a document plus a signature file.

Each one is small, and each one gives you something to talk about that is not
"the model wrote it".

## 4. Cut claims you cannot defend

If you have not operated an HSM, do not imply you have. The pack already frames
the HSM, PAdES and timestamp work as *designed, not built*; keep it that way.
Interviewers reward "I know what is missing and why" far more than a bluff.

## 5. Be straight about how it was built

If asked, say something like:

> "I built this as a work sample, with AI assistance, and I can walk you through
> every design decision and the failure cases."

That is normal in 2026 and it keeps the conversation on engineering. The risk is
not using AI; the risk is not being able to explain the result. Never present it
as client work — it is a reference implementation, and the repo says so.

## 6. Self-test before you publish

Answer these out loud, no notes:

1. Why is the document hash captured before the first signature?
2. What does the non-repudiation bit change?
3. Why require both key usage and the document-signing EKU?
4. What breaks if the CRL is stale, and what is your policy?
5. How does the retry path avoid a duplicate signature?
6. What stops a signature being replayed into another envelope?
7. What would you change for PAdES and long-term validation?
8. Where would the private keys live in production?
9. What is the first thing that breaks at scale?
10. Which test would you write next, and why?

If any answer stalls, that is the section to reread. Answers are in
`interview-notes.md`, but say them in your own words.

## 7. Use your profile in the right place

- **Proof link:** the repository — `github.com/Yardie-World/insideone-signing-proof`.
- **Profile link:** `github.com/Yardie-World` — only if the form has a separate
  portfolio/website/GitHub field. It is not evidence by itself.
