# Contact form privacy notice (English and Indonesian)

> **Laws change.** The legal facts here were checked on 2026-12-10 against official sources. Laws and their deadlines can change at any time, so please double check the current official text, or ask a lawyer, before you rely on them. This is guidance, not legal advice.

A short notice to show next to every contact, inquiry, or booking form, plus the matching section for the privacy page. Indonesia's UU PDP expects people to know what you collect and why before they send it.

Fill in the parts in [brackets]. This is a starting point, not legal advice: have a lawyer check the final text.

## Before you use it

- Collect only what you need to answer. A name, an email or phone number, and the message are usually enough. Make the phone number optional if email works.
- Don't pre-tick any box. If you also want to send marketing, ask with a separate, unticked checkbox.
- Pick a retention period you really follow, for example 12 months, and delete old messages on schedule.
- Don't forward form messages to personal email accounts. Send them to a company inbox.

## Short notice (next to the submit button)

**English**

> We use your name, contact details, and message only to answer your inquiry. We keep them for [12 months] and then delete them. Our staff and our email provider ([provider]) can see them. To see, correct, or delete your data, email [privacy@company.co.id]. Details: [link to the privacy policy].

**Bahasa Indonesia**

> Kami menggunakan nama, kontak, dan pesan Anda hanya untuk menjawab pertanyaan Anda. Data ini kami simpan selama [12 bulan], lalu kami hapus. Data ini dapat dilihat oleh staf kami dan penyedia layanan email kami ([penyedia]). Untuk melihat, memperbaiki, atau menghapus data Anda, kirim email ke [privasi@perusahaan.co.id]. Selengkapnya: [tautan ke kebijakan privasi].

## Privacy page section

**English**

> **Contact form**
>
> - **Who we are:** [Company name], [address], [privacy@company.co.id].
> - **What we collect:** your name, email address, phone number (optional), and the message you write.
> - **Why:** to answer your inquiry and, if you ask, to prepare an offer. We don't use it for marketing unless you tick the separate box.
> - **Legal basis:** [your consent / steps you asked for before a contract].
> - **Who can see it:** our staff who handle inquiries, and the providers that host our website and email ([hosting provider], [email provider]). They process it only on our instructions.
> - **Where it is stored:** [country of the servers]. When the data is stored outside Indonesia, we use providers that protect it as UU PDP requires.
> - **How long:** [12 months] after our last reply, then we delete it.
> - **Your rights:** you can ask to see, correct, or delete your data, and withdraw your consent at any time. Email [privacy@company.co.id].
> - **If something goes wrong:** if a data breach affects your data, we will tell you in writing within 3 x 24 hours, as UU PDP requires.

**Bahasa Indonesia**

> **Formulir kontak**
>
> - **Siapa kami:** [Nama perusahaan], [alamat], [privasi@perusahaan.co.id].
> - **Data yang kami kumpulkan:** nama, alamat email, nomor telepon (opsional), dan pesan yang Anda tulis.
> - **Tujuan:** untuk menjawab pertanyaan Anda dan, jika Anda minta, menyiapkan penawaran. Kami tidak menggunakannya untuk pemasaran kecuali Anda mencentang kotak terpisah.
> - **Dasar pemrosesan:** [persetujuan Anda / langkah yang Anda minta sebelum perjanjian].
> - **Siapa yang dapat melihat:** staf kami yang menangani pertanyaan, serta penyedia hosting situs web dan email kami ([penyedia hosting], [penyedia email]). Mereka hanya memproses data sesuai instruksi kami.
> - **Lokasi penyimpanan:** [negara server]. Jika data disimpan di luar Indonesia, kami menggunakan penyedia yang melindunginya sesuai UU PDP.
> - **Lama penyimpanan:** [12 bulan] setelah balasan terakhir kami, lalu kami hapus.
> - **Hak Anda:** Anda dapat meminta untuk melihat, memperbaiki, atau menghapus data Anda, serta menarik persetujuan kapan saja. Kirim email ke [privasi@perusahaan.co.id].
> - **Jika terjadi masalah:** jika terjadi kebocoran data yang memengaruhi data Anda, kami akan memberi tahu Anda secara tertulis paling lambat 3 x 24 jam, sesuai UU PDP.

## Laravel: both languages from one view

Put the short notice in `lang/en/privacy.php` and `lang/id/privacy.php`:

```php
<?php

return [
    'contact_note' => 'We use your name, contact details, and message only to answer your inquiry. '
        . 'We keep them for 12 months and then delete them. To see, correct, or delete your data, '
        . 'email privacy@company.co.id.',
    'policy_link' => 'Privacy policy',
];
```

```php
<?php

return [
    'contact_note' => 'Kami menggunakan nama, kontak, dan pesan Anda hanya untuk menjawab pertanyaan Anda. '
        . 'Data ini kami simpan selama 12 bulan, lalu kami hapus. Untuk melihat, memperbaiki, atau menghapus '
        . 'data Anda, kirim email ke privasi@perusahaan.co.id.',
    'policy_link' => 'Kebijakan privasi',
];
```

In the form's Blade view:

```blade
<p class="form-note">
    {{ __('privacy.contact_note') }}
    <a href="{{ route('privacy') }}">{{ __('privacy.policy_link') }}</a>
</p>
```
