# Firebase (Firestore, Storage, Realtime Database, Functions): short notes

Short notes: read them together with the core rules in SKILL.md and the topic guides. Facts were checked on 2026-12-24 against firebase.google.com/docs and the firebase-tools source.

`scripts/aegis_scan.py` checks `*.rules` and `database.rules.json` (rules named `firebase.*`).

## The model: rules are your backend

- Web and mobile apps talk to Firestore, Storage, and the Realtime Database directly, so Security Rules are the only access check. The Admin SDK and server libraries "bypass Cloud Firestore Security Rules"; you secure them with IAM.
- API keys for Firebase are public by design: they "only identify your Firebase project and app", and authorization comes from IAM, Security Rules, and App Check. Still restrict every key, use separate restricted keys for other Google Cloud APIs, and "never include the Gemini Developer API in the allowlist for a publicly accessible API key".
- Say this in the Security notes whenever you write rules or client code: the web API key in the app is public by design, anyone can copy it, and the rules (plus App Check) are the only guard on the data. Users often think a hidden key is the protection, or panic when a scanner finds it.
- Service account keys are real secrets. "A leaked private key for any service account in the project ... can locally sign Firebase custom tokens to impersonate any user." Avoid exported keys (use Application Default Credentials), and never ship them in an app or a repo.

## Firestore rules

```
match /orders/{orderId} {
  allow read, update: if request.auth != null && request.auth.uid == resource.data.ownerId;
  allow create: if request.auth != null && request.auth.uid == request.resource.data.ownerId
                && request.resource.data.keys().hasOnly(['ownerId', 'items', 'note']);
}
```

- The starter "test mode" rule that `firebase init` writes (`allow read, write: if request.time < timestamp.date(...)`) lets anyone read, change, and delete everything for 30 days, then blocks every client. Replace it before launch.
- Firebase's list of insecure rules: open access (`if true`, so "anyone who guesses your project ID can steal, modify, or delete the data"), any signed-in user (`if request.auth != null` on everything, close to public since anyone can sign up), and trusting an email domain without `request.auth.token.email_verified`.
- When several `match` blocks cover a path, "access is allowed if any of the conditions is true". One broad `match /{document=**}` allow overrides every narrow rule. Rules apply only at the matched path, so subcollections need their own.
- Validate writes: allowed keys (`keys().hasOnly`), types, and sizes. Never let clients write fields like `role` or `isAdmin`.
- Roles: custom claims set from the server with the Admin SDK ("they should only be set from a privileged server environment"), read in rules as `request.auth.token.admin`. The payload "must not exceed 1000 bytes" and is for access control only.

## Storage and Realtime Database

- Storage's default rules need a login for any read or write on every file. That still lets every user read everyone's files: scope paths to the owner (`match /users/{uid}/{file}` with `request.auth.uid == uid`) and check `request.resource.size` and `contentType`.
- Realtime Database denies everything by default, and ".read and .write rules cascade": a `".read": true` at a parent opens every child below it. Use `"$uid === auth.uid"` checks.

## Functions and App Check

- Callable functions get the user's token automatically: check `request.auth` and throw when it is missing, then check the role or ownership. Plain HTTP functions are open URLs: verify the ID token yourself with the Admin SDK's `verifyIdToken()`.
- App Check "helps protect your app backends from abuse by preventing unauthorized clients", but "prevents some, but not all, abuse vectors". It complements Auth and rules, never replaces them. Use `onCall({ enforceAppCheck: true }, ...)` for callables.
- Test rules with the emulator and `@firebase/rules-unit-testing` (`assertFails` for strangers, `assertSucceeds` for owners). Without a rules file the emulator "treats all projects as having open rules".

## Danger patterns to search for

```
allow read, write: if true;   allow read, write;   request.time < timestamp.date(
allow read, write: if request.auth != null;   (on {document=**} or {allPaths=**}?)
".read": true   ".write": true   (database.rules.json)
"type": "service_account"   (a key file in the repo or app?)
onRequest(   (verifies the ID token?)   onCall without request.auth checks
```
