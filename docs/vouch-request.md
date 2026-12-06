# Vouch request

A vouch is worth more when the voucher names something they personally saw, not
when they praise you in general. Make it a 60-second task: link, three specifics,
one paragraph.

Pick one person:

- a manager or tech lead you shipped with;
- a senior engineer who reviewed your work;
- a client or stakeholder who received the delivered system;
- a maintainer of a project you contributed to.

Do **not** ask a friend who only knows you socially, and do not ask three people
at once. One credible vouch beats three thin ones.

## Email (short)

**Subject:** Quick vouch request — document signing work sample

Hi {{NAME}},

I am applying for a software engineering role at insideOne and the process asks
for a vouch from someone who has seen me work. Would you be willing to write one
short paragraph?

It is about a document-signing workflow I built as a work sample: X.509 PKI,
ordered multi-party signing, revocation and a tamper-evident audit log. Repo:
https://github.com/Yardie-World/insideone-signing-proof

If it helps, the things worth looking at are:

1. the failure cases in the tests — tamper, revocation, expiry, out-of-order,
   replay;
2. the certificate profiles in `docs/pki-design.md`;
3. the trade-off table in `docs/case-study.md` (why a JSON container here and
   PAdES in production).

A few sentences on how you saw me work — ownership, judgement, how I handle
being wrong — is more useful than a summary of my CV. If you would rather I
draft something for you to edit, say the word.

Thank you,
John Macharia Mwangi

## LinkedIn / chat version

> Hi {{NAME}} — I'm applying to insideOne and they ask for a vouch from someone
> who's seen me work. Could you write 3–4 sentences on this? https://github.com/Yardie-World/insideone-signing-proof It's a
> document-signing proof: PKI, ordered signing, revocation, audit trail. Happy to
> send a draft you can edit. Thanks!

## What to ask the voucher to confirm (only if they ask)

- how long they have known your work;
- one concrete thing you owned end to end;
- how you handled a mistake, an outage or a disagreement;
- whether they would work with you again.

Do not ask them to confirm skills they never saw. A vouch that overreaches is
easy to discount.

## If they say yes

- Send the repo link again in one message.
- Offer a draft, clearly labelled "edit freely".
- Tell them the context: role, company, what the process does with it.
- Follow up once after four days; then let it go.
- Thank them and tell them the outcome either way.

## Draft they can edit

> I worked with John Macharia Mwangi on {{PROJECT/CONTEXT}} for {{DURATION}}. They owned
> {{CONCRETE THING}} end to end, including {{HARD PART}}. What stood out was
> {{JUDGEMENT/OWNERSHIP EXAMPLE}}. When {{MISTAKE/INCIDENT}} happened, they
> {{HOW THEY HANDLED IT}}. I would work with them again.
