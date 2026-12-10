# Self-hosted and LAN apps (POS, kiosks, on-site servers)

Apps that run on a server inside a shop or office (for example a mini PC running Docker, with tablets on the shop WiFi) avoid some internet risks and add others: shared devices, physical access, weak WiFi, and nobody technical on site.

## Network

- Put the server, POS devices, and printers on their own WiFi network or VLAN, separate from guest WiFi. A customer on the guest network must not be able to reach the POS server, the printers, or the router's admin page.
- Change default passwords on the router, printers, and NAS, and turn off WPS and UPnP.
- Expose only the web port (443) on the LAN. The database and Redis listen only on the internal Docker network.
- Never port-forward the server to the internet for remote access. Use an outbound tunnel or VPN (Tailscale, WireGuard, or Cloudflare Tunnel with Access) for the owner dashboard, support, and updates.
- Treat the LAN as untrusted anyway: keep authentication, authorization, and HTTPS on the inside too.

## HTTPS on a LAN

- Browsers allow service workers (PWA install and offline mode), camera access, and other features only in a secure context: HTTPS, or `localhost`. A PWA served from plain `http://192.168.1.10` won't install or work offline.
- Two workable options: a real domain that points to the server's LAN IP (for example `pos.shop1.yourdomain.com`) with a Let's Encrypt certificate obtained through the DNS-01 challenge, or your own local certificate authority (mkcert, step-ca) installed on every device. The real-domain approach scales better across many sites.
- Some routers block public DNS names that resolve to private IPs (DNS rebinding protection). Test on site, or run local DNS on the server or router.
- Never train staff to click through certificate warnings. It teaches them to accept attacks.

## Device logins on shared terminals

- Register each device (POS, waiter tablet, kitchen display) with its own revocable token tied to a device record, with only the abilities it needs (for example `orders:create` for POS, `kitchen:read` for the kitchen display). A lost or stolen tablet gets revoked from the back office.
- Staff sign in on a registered device with name plus PIN (see `auth-sessions.md`), and the staff session ends at shift close or after inactivity. The device token alone grants nothing sensitive.
- Owner and admin functions need a full account with MFA, never just a PIN.
- Lock tablets into the app (Android app pinning, or a kiosk or MDM app) so nobody can wander into settings, other apps, or the address bar.

## Offline data and sync

- Data cached on devices (IndexedDB or Dexie, localStorage, service worker caches) can be read by anyone holding the unlocked device. Store only what the screens need: no full customer lists, cost prices, or extra tokens. Clear it on logout and when a device is revoked.
- Offline orders are client input. When they sync, the server re-validates permissions, prices, discounts, stock, and timestamps, and rejects or flags anything it wouldn't have allowed online.
- Give every offline record a client-generated UUID and make sync idempotent, so retries never create duplicate orders or payments.
- Record which device and which staff member created each record.

## Realtime (websockets)

- Use private channels with authorization for anything that isn't public. With Laravel Reverb and Echo, the callbacks in `routes/channels.php` check permission and branch.
- Send each screen only what it needs. Kitchen and waiter channels don't need payment or customer contact details.

## Printers, cash drawers, and hardware

- Network printers accept jobs from anyone on the LAN. Keep them on the staff network and print only through the server.
- Opening the cash drawer without a sale needs a permission and gets logged.

## Physical security

- The server sits somewhere staff, and sometimes customers, can reach. Use full-disk encryption (LUKS with TPM unlock so it can reboot unattended), a BIOS password, disabled USB boot, a locked cabinet, and a UPS.
- Back up off-site, encrypted, and test restores. A stolen or dead mini PC must not mean lost data.

## Updates and licensing for installs you ship

- Deliver updates over an authenticated channel, sign the images or packages, deploy by digest, and keep a rollback (see `dependencies.md`).
- Give each site its own credentials: its own registry pull token, backup keys limited to its own bucket or prefix, and its own API keys. One stolen mini PC must never expose other customers' data or backups.
- Sign license keys with a private key that never leaves your license server (Ed25519 works well); installs verify them with the public key. Code obfuscation such as ionCube slows copying but isn't security, so keep real secrets off customer machines.
- Remote support access is opt-in per session, logged, and revocable.
