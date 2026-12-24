# Incident response plan (Aegis template)

> **Laws change.** The legal facts here were checked between 2026-12-10 and 2026-12-24 against official sources. Laws and their deadlines can change at any time, so please double check the current official text, or ask a lawyer, before you rely on them. This is guidance, not legal advice.

Fill this in before you need it, keep a printed copy, and review it every six months.

## Contacts

| Role | Name | Phone or WhatsApp | Backup person |
|---|---|---|---|
| Incident lead (decides) | | | |
| Technical lead (fixes) | | | |
| Business owner (approves notices) | | | |
| Hosting, domain, and CDN support | | | |
| Payment gateway support (Midtrans, Xendit) | | | |
| Lawyer or data protection officer | | | |

## Severity

- **Critical:** personal data or money exposed, site taken over, or ransomware. Start the 3 x 24 hour UU PDP clock now.
- **High:** a vulnerability being actively exploited, or a leaked secret.
- **Medium:** a vulnerability found but not yet exploited.

## First hour

1. Write down when you learned about it, who reported it, and what they saw.
2. Contain it: put the affected feature or the site in maintenance mode, revoke sessions and tokens, rotate exposed keys (APP_KEY, database, payment gateway, Supabase, API keys), and block attacking IPs at the CDN.
3. Preserve evidence: copy the web, app, and database logs, and snapshot the server or database before changing more.
4. Start a timeline: time, what happened, who did what.

## Within 3 x 24 hours when personal data is involved

UU PDP Article 46 requires a written notice to the affected people and to the data protection agency within 3 x 24 hours of a personal data protection failure, and to the public when it disrupts public services or seriously affects the public interest. The notice covers at least:

- which personal data was exposed,
- when and how it was exposed,
- what you are doing to handle it and recover.

If you are a processor for clients (for example, software you sell to restaurants), tell the affected clients right away so they can notify their own customers. Have a lawyer review the notice whenever possible.

If affected people live in other countries, their laws run their own clocks, often shorter (72 hours under the GDPR, 3 business days in Brazil, 3 to 5 days for a first report in Japan). List the countries here, with each deadline from `references/privacy-laws.md`, and work to the shortest one.

## Fix and recover

1. Find the root cause and fix it, then search the code for the same bug elsewhere.
2. Restore clean data from backups if anything was changed, deleted, or encrypted.
3. Watch the logs closely for a repeat for at least two weeks.

## Afterwards

- Write a short report: timeline, root cause, impact, and what changed.
- Add a test or scan rule so the same bug can't come back.
- Update this plan with what you learned.

## Notice template (Bahasa Indonesia)

Full templates in English and Indonesian (to the people affected, to the regulator, to your clients if you are a processor, a public statement, and the breach record) are in `assets/privacy/breach-notices.md`. The short version:

```
Subjek: Pemberitahuan insiden keamanan data pribadi

Yth. [Nama],

Pada [tanggal], kami menemukan insiden keamanan yang mungkin melibatkan data pribadi Anda.

Data yang terdampak: [contoh: nama, nomor telepon, riwayat pesanan].
Waktu dan cara kejadian: [ringkasan singkat].
Langkah yang sudah kami ambil: [contoh: menutup celah, mengganti kunci akses, memperketat pemantauan].
Yang dapat Anda lakukan: [contoh: waspadai pesan yang mengatasnamakan kami, ganti kata sandi].

Jika ada pertanyaan, hubungi kami di [kontak].

Hormat kami,
[Nama usaha]
```
