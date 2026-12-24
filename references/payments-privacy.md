# Payments and personal data

> **Laws change.** The legal facts here were checked between 2026-12-10 and 2026-12-24 against official sources. Laws and their deadlines can change at any time, so please double check the current official text, or ask a lawyer, before you rely on them. This is guidance, not legal advice.

## Payments

- Never handle raw card numbers. Use the gateway's hosted checkout or SDK (Midtrans Snap, Xendit Invoices or Payment Links, Stripe Checkout or Elements). That keeps most PCI DSS requirements off your plate.
- Compute amounts on the server from database prices. Never trust a total sent by the client.
- Mark an order paid only after a verified webhook, ideally confirmed with a status check against the gateway's API (see `api-abuse.md`, and `references/payments-webhooks.md` for each provider's signature). A customer's screenshot of a successful QRIS or bank transfer is not proof of payment.
- Server keys stay on the server; only client keys go to the front end. Use sandbox keys in development.
- Make payment creation and webhook handling idempotent (one idempotency key per order) so double taps and retried callbacks never charge or credit twice.
- Refunds and voids need a specific permission, an audit log entry, and manager approval above a threshold.
- Reconcile daily: compare the gateway's settlement report with your orders. Mismatches are how both fraud and bugs show up.

## Personal data (customers and staff)

- Collect only what the feature needs, often just a name and phone number. Don't collect ID card (KTP) numbers, birth dates, or addresses unless you really need them.
- Indonesia's Personal Data Protection Law (UU No. 27 of 2022, fully in force since October 2024) applies when you process personal data of people in Indonesia. Its implementing regulation, PP 33/2026, was promulgated on 16 July 2026 and takes effect on 16 January 2027. In practice:
  - Have a lawful basis for each kind of processing; explicit consent is one of six bases, not the only one.
  - Publish a clear privacy notice, and let people access, correct, and delete their data.
  - Sign a written agreement with every processor that handles the data (hosting, backups, error tracking, messaging). Under PP 33/2026 a processor needs the controller's prior written approval before using a sub-processor.
  - Stop processing and delete data when the retention period ends or its purpose is done.
  - After a breach, notify the affected people and the data protection agency in writing within 3 x 24 hours (UU PDP Article 46), and the public too when the breach disrupts public services or seriously affects the public interest.
  - Administrative fines can reach 2% of annual revenue (UU PDP Article 57).
  - The supervisory agency was still being set up as of September 2026, which doesn't pause any of these obligations.
- If businesses use your software and your service also touches their data (cloud backups, remote dashboards, support access, error tracking), they are usually the data controllers and you are their processor. Spell out responsibilities in a written data processing agreement, and list your own sub-processors (for example Sentry or Cloudflare R2) so clients can approve them.
- A sign-up "I agree to the Terms and Privacy Policy" checkbox needs real pages behind it. A checkbox with nothing to agree to records no informed consent and leaves people without the privacy notice the law expects.
- Give people a way to delete their account, or at least a clear way to ask for it, and decide what happens to their data in backups and logs. An app that holds money, health, or finance data and has no deletion path is a common UU PDP gap.
- Every form that collects personal data (contact, inquiry, booking) needs a short notice next to it: what you collect, why, how long you keep it, and who to contact. Start from `assets/privacy/contact-form-notice.md` (English and Indonesian), and track PP 33/2026 work with `assets/privacy/pp33-checklist.md`.
- Mask personal data in screens and logs where the full value isn't needed, and limit exports to permitted roles, with logging.
- Set retention periods, and delete or anonymize data you no longer need.
- Don't copy production personal data into development or test environments without masking it.
- Marketing messages by WhatsApp or email need opt-in and an easy opt-out.
- When users are outside Indonesia (EU, UK, California, Singapore, Australia, and others), read `references/privacy-laws.md` for which laws apply and their breach-notice deadlines.
- Flag legal and compliance questions, but leave the final call to a qualified lawyer.
