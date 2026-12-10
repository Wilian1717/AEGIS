# Threat modeling (quick and practical)

Use this for a new app or a major feature: payments, roles, uploads, a public API, offline sync, multi-tenancy, or an AI feature. Ten to fifteen minutes is usually enough. The goal is to find design holes while they are still cheap to fix.

## 1. Describe the system in a few lines

- **Actors:** guest, customer, staff roles (cashier, waiter, kitchen, manager, owner), admin, other systems (payment gateway, WhatsApp, AI provider).
- **Data:** what is stored and how sensitive it is (money, personal data, secrets, business data).
- **Entry points:** pages, API routes, server actions, webhooks, scheduled jobs, queue workers, websocket channels, devices, AI tools.
- **Trust boundaries:** browser to server, device to server, server to database, your server to third parties, shop LAN to internet, user content to a model prompt.

## 2. Ask STRIDE questions at each boundary

| Threat | Question | Typical defense |
|---|---|---|
| Spoofing | Can someone pretend to be another user, device, or service? | Strong auth, MFA, device tokens, signed webhooks |
| Tampering | Can someone change data in transit or in a request (prices, IDs, roles, synced offline data)? | Server-side validation and recomputation, HTTPS, signatures |
| Repudiation | Could someone deny an action we can't prove? | Audit log with user, device, time, and before/after values |
| Information disclosure | What could leak: other users' records, secrets, errors, logs, backups, prompts? | Per-record authorization, minimal responses, encryption, generic errors |
| Denial of service | What breaks, or costs money, at 10,000 requests a minute? | Rate limits, quotas, queues, timeouts, a CDN |
| Elevation of privilege | Can a lower role reach a higher role's action? | Permission check per action, deny by default, tests |

## 3. Write abuse cases next to the use cases

For each feature, write one or two "as an attacker I want to..." lines. Examples:

- As a customer, I change the order ID in the receipt URL to read other people's receipts.
- As a cashier, I call the refund endpoint directly, skipping the manager approval screen.
- As anyone, I replay a "payment success" webhook to mark an unpaid order as paid.
- As anyone, I hide instructions in a review so the AI summary tells staff to give me a discount.

Each abuse case becomes a test or a specific defense.

## 4. Decide, record, revisit

For each risk, decide: fix now, fix before launch, or accept with a reason and an owner. Record the list in the pull request description or a `SECURITY.md` in the repo, and revisit it whenever the feature changes.

## Output format when the user asks for a threat model

```
### Threat model: <feature>
Assets: <what we protect>
Actors and entry points: <short list>
Top risks:
1. [High] <abuse case> -> <defense> (status: fix now / before launch / accepted because ...)
2. ...
Tests to add: <list>
```
