# SPF, DKIM, and DMARC records

These three DNS records stop attackers from sending email that looks like it comes from your domain, and they keep your real mail out of spam folders. Since 1 February 2024, Gmail requires SPF or DKIM from every sender, and SPF, DKIM, and DMARC from senders of more than 5,000 messages a day (checked 2026-12-11).

Replace `example.co.id` with your domain. Add the records in your DNS provider (Cloudflare, your registrar, or the hosting panel).

## SPF: who may send

One SPF record per domain. List every service that sends mail as your domain: your mailbox provider, the hosting server, and services like transactional email or newsletters. Each provider documents its own `include:` value.

```
example.co.id.   TXT   "v=spf1 include:_spf.google.com ~all"
```

- `~all` marks other senders as suspicious, and `-all` rejects them. Start with `~all`; DMARC does the enforcing.
- SPF allows at most 10 DNS lookups. Each `include:`, `a`, and `mx` counts, so remove services you no longer use.
- On cPanel hosting, the Email Deliverability page writes SPF and DKIM for the host's mail server. Merge its values into your one SPF record instead of adding a second one.

## DKIM: a signature on every message

Your email provider generates the key and tells you the selector name. You publish the public key:

```
selector1._domainkey.example.co.id.   TXT   "v=DKIM1; k=rsa; p=<public key from your provider>"
```

Use 2048-bit keys where the provider offers them. Each sending service gets its own selector.

## DMARC: what to do with mail that fails

Start in report-only mode and read the reports for 2 to 4 weeks:

```
_dmarc.example.co.id.   TXT   "v=DMARC1; p=none; rua=mailto:dmarc-reports@example.co.id"
```

When the reports show that all your real mail passes SPF or DKIM, tighten it step by step:

```
_dmarc.example.co.id.   TXT   "v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@example.co.id"
_dmarc.example.co.id.   TXT   "v=DMARC1; p=reject; rua=mailto:dmarc-reports@example.co.id"
```

DMARC needs the domain in the visible From address to match the domain that passed SPF or DKIM. In Laravel, `MAIL_FROM_ADDRESS` must use the domain these records protect. If the reports go to an address on another domain, that domain must publish an authorization record; report services explain how.

## A domain that never sends email

Parked domains and spare domains get spoofed too. Tell receivers to reject everything:

```
example.co.id.                TXT   "v=spf1 -all"
_dmarc.example.co.id.         TXT   "v=DMARC1; p=reject;"
*._domainkey.example.co.id.   TXT   "v=DKIM1; p="
example.co.id.                MX    0 .
```

The last line is a null MX record, which says the domain accepts no mail.

## Check the records

```bash
nslookup -type=txt example.co.id
nslookup -type=txt _dmarc.example.co.id
```

Or send a message to a Gmail account, open it, choose "Show original", and check that SPF, DKIM, and DMARC all say PASS.

Security notes: these records protect your customers from fake invoices and phishing that use your name. Protect the DNS account itself with MFA, because whoever controls DNS controls these records.
