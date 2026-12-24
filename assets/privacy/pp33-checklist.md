# PP 33/2026 and UU PDP checklist

> **Laws change.** The legal facts here were checked on 2026-12-10 against official sources. Laws and their deadlines can change at any time, so please double check the current official text, or ask a lawyer, before you rely on them. This is guidance, not legal advice.

A working checklist for websites and apps that process personal data of people in Indonesia. Tick items as you finish them and keep the evidence (a signed agreement, a config file, a screenshot) next to each one.

Status, checked 2026-12-10: UU PDP (UU No. 27 of 2022) has been fully in force since October 2024. Its implementing regulation, PP 33/2026, was promulgated on 16 July 2026 and takes effect on 16 January 2027. This checklist is not legal advice. Confirm the details against the official text and with a lawyer, especially for health, financial, or children's data.

## New from PP 33/2026 (ready by 16 January 2027)

- [ ] **Written agreement with every processor.** List everyone who handles the data for you, then sign an agreement with each: hosting, database (Supabase, AWS), backup storage, email and WhatsApp gateways, error tracking (Sentry), analytics, and the agency or freelancer who maintains the site. Some services, like payment gateways, may act as controllers in their own right, so ask your lawyer how to treat them.
- [ ] **Approval before sub-processors.** A processor needs the controller's prior written approval before it uses a sub-processor. If you are the processor (an agency or a SaaS used by businesses), keep a list of your sub-processors and get each client's written approval before you add one.
- [ ] **Deletion when retention ends.** Set a retention period for each kind of data, and delete or anonymize the data when it ends. Include backups, logs, and exports, which keep data long after the app deletes it (`assets/laravel/backup-setup.md`, `assets/laravel/activitylog-setup.md`).

## Already required by UU PDP

- [ ] **A lawful basis for each purpose.** Consent is one of six bases, not the only one. Write down which basis each purpose uses.
- [ ] **A privacy notice** for every form and on the privacy page (`assets/privacy/contact-form-notice.md`). A sign-up "I agree" checkbox must link to real terms and a real privacy page.
- [ ] **Consent records** where consent is the basis: what the person agreed to, and when. Separate, unticked boxes for marketing.
- [ ] **A way to use their rights:** see, correct, and delete their data, and withdraw consent. Give users an account deletion option, or at least a clear address to ask, and answer within the deadlines the law sets.
- [ ] **A breach plan.** Notify the affected people and the data protection agency in writing within 3 x 24 hours (UU PDP Article 46). Fill in `assets/incident-response.md` before you need it.
- [ ] **Security measures that fit the risk:** the Aegis level for the site, access control, encryption in transit and at rest, and an audit log for admin actions.
- [ ] **Extra care for specific data** (health, biometric, genetic, criminal records, children's data, and personal financial data). Large-scale or high-risk processing calls for an impact assessment, and some organizations must appoint a data protection officer. Check with your lawyer whether either applies.
- [ ] **Cross-border transfers.** Hosting outside Indonesia (Supabase, Vercel, or a Singapore region) is a transfer abroad, which UU PDP allows only under set conditions. Write down where the data is stored and which condition you rely on.
- [ ] **A record of processing:** what data, why, where it is stored, who can see it, and how long you keep it. One table per system is enough to start.

## Evidence Aegis can give you

| Item | Evidence |
|---|---|
| Security measures | Scan and probe reports, and the audit scorecard (`references/levels.md`) |
| Deletion when retention ends | Backup cleanup settings, the activity log retention setting, and scheduled deletion jobs |
| Breach plan | A filled-in `assets/incident-response.md` |
| Processor list | Your env files and config list the services in use: compare them with your signed agreements |
