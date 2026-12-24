# Breach notice templates (English and Indonesian)

> **Laws change.** The legal facts here were checked on 2026-12-24 against official sources. Laws and their deadlines can change at any time, so please double check the current official text, or ask a lawyer, before you rely on them. This is guidance, not legal advice.

Ready-to-fill notices for a personal data breach: to the people affected, to the regulator, from a processor to its client, and for the public. Use them with the incident plan in `assets/incident-response.md` and the deadlines in `references/privacy-laws.md`.

Fill in the parts in [brackets]. This is a starting point, not legal advice: have a lawyer check the final text before you send it, but don't let the review run past the deadline. Facts about what each law requires were checked on 2026-12-24 (UU PDP Article 46, GDPR Articles 33 and 34 on legislation.gov.uk, California's notice rules from the SB 446 committee analyses).

## Before you send

1. **Fill in the fact sheet below once.** Every notice draws from it, so they all say the same thing.
2. **List who must be told and by when.** For each country your affected users live in, take the deadline from `references/privacy-laws.md` and work to the shortest. Indonesia: the people affected and the data protection agency, in writing, within 3 x 24 hours.
3. **Say only what you know.** Write "we are still investigating" rather than guessing. The GDPR allows information in phases when you can't give it all at once, without undue further delay. Send an update when you learn more.
4. **Don't make the breach worse.** Put no extra personal data in the notice (no full card numbers, no passwords). Never ask people to click a link and log in, or to reply with passwords or codes: attackers copy breach notices for phishing. Tell people to go to your site by typing the address.
5. **Send from your real domain** and channel (the email address and app people already know), and keep a copy of every notice with the time it was sent. Those copies are your proof you met the deadline.
6. **Write in plain words.** California requires plain language and the GDPR requires "clear and plain language" for notices to people. Short sentences, no legal terms, no blaming the customer.

## Fact sheet (fill in first)

```
Incident ID:                  [INC-2026-001]
Organisation:                 [legal name], [address], [website]
Contact for this incident:    [name or role], [email], [phone]   (GDPR: the DPO or other contact point)
When it happened:             [date and time, or "between [date] and [date]", or "not yet known"]
When we became aware:         [date and time]   (most deadlines count from here)
How we found out:             [alert, customer report, researcher, police, ...]
What happened:                [one or two plain sentences, e.g. "an attacker used a stolen staff password to download the customer list"]
Data involved:                [names, emails, phone numbers, addresses, order history, hashed passwords, ...]
Data NOT involved:            [e.g. card numbers (handled by the payment gateway), plain-text passwords]
People affected:              [exact or approximate number], in [countries]
Records affected:             [approximate number of records]
Likely consequences:          [e.g. phishing emails and calls using their name and order details]
Done so far:                  [closed the hole, reset staff passwords, revoked sessions, rotated keys, told the police, ...]
Planned next:                 [e.g. security review by [date], extra monitoring for 30 days]
What people can do:           [watch for messages pretending to be us, change their password here, ...]
Regulators to notify:         [agency, deadline, sent at, reference number]
Clients to notify (processor):[client, contact, sent at]
```

## 1. Notice to the people affected

### English

For people in California, title it exactly "Notice of Data Breach". California also sets type and format rules and a list of required contents (Civil Code 1798.82(d)); the headings below are the usual ones (not verified, please double check).

```
Subject: Notice of Data Breach: [Organisation] customer data

Dear [Name],

We are writing to tell you about a security incident that involved some of your personal data. We are sorry this happened.

What happened
On [date we became aware], we found that [plain description, e.g. "an unauthorised person accessed our customer database using a stolen staff password"]. It happened [on date / between date and date / we are still confirming when].

What information was involved
[Name, email address, phone number, delivery address, and order history.]
[Not involved: card numbers, which are handled by our payment provider, and your password.]

What we are doing
We [closed the access, reset all staff passwords, turned on two-step login for staff, and added extra monitoring]. We have reported the incident to [regulator]. [We will contact you again if we learn anything that changes this notice.]

What you can do
- Be careful with emails, calls, or messages that claim to be from us and mention your orders. We will never ask for your password, a one-time code, or payment by message.
- [If passwords were involved: change your password by going to [website] yourself, not through a link, and change it anywhere else you used the same one.]
- [If phone numbers were involved: ignore unexpected requests to share verification codes.]

For more information
Contact [name or team] at [email] or [phone], [hours]. You can also read updates at [website]/security-incident.

[Name], [role]
[Organisation]
```

### Bahasa Indonesia

UU PDP Pasal 46 meminta pemberitahuan tertulis paling lambat 3 x 24 jam yang memuat paling sedikit: data pribadi yang terungkap, kapan dan bagaimana data terungkap, dan upaya penanganan serta pemulihan.

```
Subjek: Pemberitahuan insiden keamanan data pribadi [Nama usaha]

Yth. [Nama],

Kami ingin memberi tahu Anda tentang insiden keamanan yang melibatkan sebagian data pribadi Anda. Kami mohon maaf atas kejadian ini.

Apa yang terjadi
Pada [tanggal kami mengetahuinya], kami menemukan bahwa [uraian singkat, misalnya "pihak yang tidak berwenang mengakses basis data pelanggan kami menggunakan kata sandi staf yang dicuri"]. Kejadian ini terjadi [pada tanggal ... / antara tanggal ... dan ... / masih kami pastikan].

Data yang terdampak
[Nama, alamat email, nomor telepon, alamat pengiriman, dan riwayat pesanan.]
[Tidak terdampak: nomor kartu pembayaran, yang dikelola oleh penyedia pembayaran kami, dan kata sandi Anda.]

Langkah yang sudah kami ambil
Kami telah [menutup akses tersebut, mengganti semua kata sandi staf, mewajibkan login dua langkah untuk staf, dan memperketat pemantauan]. Kami telah melaporkan insiden ini kepada [lembaga pelindungan data pribadi]. [Kami akan menghubungi Anda lagi jika ada informasi baru.]

Yang dapat Anda lakukan
- Waspadai email, telepon, atau pesan WhatsApp yang mengatasnamakan kami dan menyebut pesanan Anda. Kami tidak pernah meminta kata sandi, kode OTP, atau pembayaran melalui pesan.
- [Jika kata sandi terdampak: ganti kata sandi dengan membuka [situs] sendiri, bukan melalui tautan, dan ganti juga di layanan lain yang memakai kata sandi yang sama.]
- [Jika nomor telepon terdampak: abaikan permintaan tak terduga untuk membagikan kode verifikasi.]

Informasi lebih lanjut
Hubungi [nama atau tim] di [email] atau [telepon], [jam layanan]. Perkembangan terbaru juga kami muat di [situs]/insiden-keamanan.

Hormat kami,
[Nama], [jabatan]
[Nama usaha]
```

## 2. Notice to the regulator

Use the regulator's own form or portal when it has one, and paste from here. Check each regulator's current reporting channel before an incident, and write it in the incident plan.

### Bahasa Indonesia (lembaga pelindungan data pribadi, UU PDP)

```
Perihal: Pemberitahuan kegagalan pelindungan data pribadi

Kepada Yth.
[Lembaga pelindungan data pribadi]
[Alamat atau kanal pelaporan]

Dengan hormat,

Sesuai Pasal 46 Undang-Undang Nomor 27 Tahun 2022 tentang Pelindungan Data Pribadi, kami menyampaikan pemberitahuan berikut.

1. Pengendali data pribadi: [nama badan hukum], [alamat], [NIB jika ada].
2. Narahubung: [nama], [jabatan], [email], [telepon].
3. Waktu kejadian: [tanggal dan jam, atau rentang waktu]. Waktu kami mengetahui: [tanggal dan jam].
4. Cara kejadian: [uraian singkat, misalnya akses tanpa izin melalui kata sandi staf yang dicuri].
5. Data pribadi yang terungkap: [jenis data]. Perkiraan jumlah subjek data: [jumlah]. Perkiraan jumlah catatan: [jumlah].
6. Dampak yang mungkin timbul: [misalnya penipuan atau phishing yang memakai nama dan riwayat pesanan].
7. Upaya penanganan dan pemulihan: [langkah yang sudah dan akan diambil].
8. Pemberitahuan kepada subjek data: [sudah dikirim pada tanggal ... melalui ... / dijadwalkan pada ...].
9. [Jika ada informasi yang belum lengkap: informasi tambahan akan kami sampaikan paling lambat ...]

Lampiran: contoh pemberitahuan kepada subjek data.

Hormat kami,
[Nama], [jabatan]
[Nama badan hukum]
```

### English (GDPR supervisory authority, or any regulator that wants the same facts)

GDPR Article 33(3) sets the minimum: the nature of the breach with, where possible, the categories and approximate numbers of people and records; the name and contact details of the DPO or other contact point; the likely consequences; and the measures taken or proposed, including steps to reduce harm. A notice after 72 hours must give the reasons for the delay.

```
Subject: Personal data breach notification, [Organisation], [Incident ID]

1. Controller: [legal name], [address], [EU representative, if you have one].
2. Contact point: [DPO or other contact], [email], [phone].
3. Timeline: breach [date/time or range]; became aware [date/time]; this notice [date/time].
   [If later than 72 hours after becoming aware: reasons for the delay.]
4. Nature of the breach: [confidentiality / integrity / availability]; [what happened and how].
5. Categories of data subjects: [customers, staff, ...]; approximate number: [n]; countries: [list].
6. Categories of personal data: [list]; approximate number of records: [n]. Special categories involved: [yes/no, which].
7. Likely consequences: [phishing, fraud, distress, ...].
8. Measures taken: [containment, resets, key rotation, police report, ...].
   Measures proposed: [review, monitoring, ...]. Measures to reduce harm to people: [...].
9. Communication to data subjects: [sent on date / planned on date / not required because ... (Article 34(3))].
10. Other authorities or countries notified: [list].
11. Information still to come: [what, and when we expect to send it].
```

## 3. From a processor to its client

When you run software or hosting for other businesses, they own the data and must notify their customers and regulators. The GDPR, Thailand, Singapore, and California all require the processor to tell the controller, and the GDPR says "without undue delay". Tell your client within hours, not days, so their own clock still works for them.

### English

```
Subject: URGENT: security incident affecting [Client] data in [Product], [Incident ID]

Dear [Client contact],

On [date and time] we became aware of a security incident in [product or service] that affects personal data we process for you.

- What happened: [plain description].
- Data involved: [categories], about [n] of your customers' records, [countries if known].
- When: [date/time or range].
- What we have done: [containment steps].
- What we need from you: decide on notices to your customers and regulators. We can give you [a list of affected records, logs, a draft notice] by [time].
- Contact for this incident: [name], [phone], [email], available [hours].

We will send an update by [time] even if nothing has changed.

[Name], [role], [Company]
```

### Bahasa Indonesia

```
Subjek: PENTING: insiden keamanan yang memengaruhi data [Klien] di [Produk], [ID insiden]

Yth. [Kontak klien],

Pada [tanggal dan jam] kami mengetahui adanya insiden keamanan pada [produk atau layanan] yang memengaruhi data pribadi yang kami proses untuk Anda.

- Apa yang terjadi: [uraian singkat].
- Data yang terdampak: [jenis data], sekitar [jumlah] catatan pelanggan Anda.
- Waktu kejadian: [tanggal/jam atau rentang waktu].
- Langkah yang sudah kami ambil: [langkah penanganan].
- Yang perlu Anda putuskan: pemberitahuan kepada pelanggan Anda dan kepada lembaga pelindungan data pribadi (UU PDP memberi waktu 3 x 24 jam). Kami dapat menyiapkan [daftar data terdampak, log, draf pemberitahuan] paling lambat [jam].
- Narahubung insiden: [nama], [telepon], [email], siap dihubungi [jam].

Kami akan mengirim kabar terbaru paling lambat [jam], meskipun belum ada perubahan.

[Nama], [jabatan], [Perusahaan]
```

## 4. Public statement (website, social media, app banner)

For when you can't reach everyone directly (the GDPR allows a public notice when contacting each person would take disproportionate effort), when UU PDP asks for a public notice because public services or the public interest are seriously affected, or when the news is already out.

### English

```
Security incident update, [date]

On [date] we found that [plain description]. The data involved was [categories]. [Card numbers and passwords were not involved.]
We have [containment steps] and reported the incident to [regulator]. We are contacting the people affected [by email / in the app].
We will never ask for your password, a one-time code, or payment by message. If you get such a request in our name, ignore it.
Questions: [email or phone]. We will update this page by [date].
```

### Bahasa Indonesia

```
Informasi insiden keamanan, [tanggal]

Pada [tanggal] kami menemukan bahwa [uraian singkat]. Data yang terdampak: [jenis data]. [Nomor kartu dan kata sandi tidak terdampak.]
Kami telah [langkah penanganan] dan melaporkan insiden ini kepada [lembaga pelindungan data pribadi]. Kami sedang menghubungi pihak yang terdampak [melalui email / aplikasi].
Kami tidak pernah meminta kata sandi, kode OTP, atau pembayaran melalui pesan. Jika menerima permintaan seperti itu atas nama kami, abaikan.
Pertanyaan: [email atau telepon]. Halaman ini akan kami perbarui paling lambat [tanggal].
```

## 5. Follow-up update

```
Subject: Update on the security incident of [date] / Kabar terbaru insiden keamanan [tanggal]

Since our notice on [date], we have learned [new facts]. [The data involved is now confirmed as ... / fewer people were affected than we first thought.]
We have also [new steps]. [Nothing you need to do has changed. / Please also ...]
Contact: [email or phone].
```

## 6. Breach record (keep one for every breach, even ones you don't report)

The GDPR (Article 33(5)) requires a record of every breach: the facts, its effects, and the action taken, so the regulator can check you followed the rules. Canada wants breach records kept for 2 years. A row per incident in a private document is enough.

| Field | Example |
|---|---|
| Incident ID | INC-2026-001 |
| Became aware (date, time, who) | 2026-12-01 09:40, alert from login monitoring |
| What happened | Staff account logged in from abroad and exported the customer list |
| Data and number of people | Names, emails, order history; 1,240 people (Indonesia 1,100, Singapore 140) |
| Risk to people (low, real, high) and why | Real: phishing using order details |
| Notified (who, when, how) | Customers 2026-12-02 by email; agency 2026-12-02 via portal; PDPC 2026-12-03 |
| Not notified, and why | [e.g. not notifiable under the PDPA: under 500 people and no significant harm] |
| Fix and follow-up | Staff MFA enforced, export rate limit, review on 2026-12-15 |
| Evidence kept | Log copies, notice copies with send times |
