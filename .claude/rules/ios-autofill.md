---
paths:
  - "ios/DreamshiftAutoFill/**"
  - "ios/Dreamshift/AutoFillList.swift"
  - "ios/Dreamshift/AutoFillDemo.swift"
  - "ios/Dreamshift/PasswordShared.swift"
---

`ios/DreamshiftAutoFill`: the iPhone's AutoFill credential provider extension (Dreamshift's own vaults as the phone's password manager, docs/passwords.md "On the phone"): it reads the vaults the app last saw and opens one login with Face ID.

- The list (`ios/Dreamshift/AutoFillList.swift`, shared with the app's demo `-demoAutofill password|code`, VaultView +
  `AutoFillDemo.swift`, shots `pw-autofill*` in scripts/ios-shots.sh): row = `displayTitle` + star, the username
  (primary colour), `siteLabel` · vault · 2FA / Passkey; code mode: only logins with a code, live code + ring where
  open. `displayTitle`/`siteLabel` are ports of `server/pwmatch.ts` (cases `shared/passwords/pwmatch.cases.json`,
  `PwMatchTests`).
- Usernames: `PwShared.rememberUsers` after every Face ID (extension: only what is missing; app: all), a free vault's
  `user` from the server (`PwItem.user`). Keyboard bar `user` is never the bare title (`Entry.shown`).
- One unlock per sign-in (G2): `PwShared.FillGrant` in the shared Keychain group (`WhenUnlockedThisDeviceOnly`), 90 s,
  one login on one registrable domain, used by `provideCredentialWithoutUserInteraction`, the list and the code list;
  any other request, server switch (`switchPage`), unpair (`clear`) or the person's Lock (Settings › Passwords and
  keys) deletes it; leaving the page or the app (which locks only the page, `PwSession.lock`) does not; never
  extended. Measured on the monotonic clock of this boot (`at` = CLOCK_MONOTONIC, `boot` = kern.bootsessionuuid,
  `grantHolds`): a change of the phone's time neither lengthens nor shortens it, a restart ends it. Tradeoff: the vault
  token sits in the Keychain without user presence for those 90 s. Passkeys always ask. There is no "ask every time"
  setting; adding one is a settings change on every app.
- Uses: `PwShared.recordUse` queues `{vault, item, site, at}` (`useq`); the app sends them after the saves
  (`sendUses` in PasswordVaults.swift, `POST /api/vault/passwords/used`).
- Live test (`-f shots=autofill-live` on `.github/workflows/ios.yml`, `scripts/ios-autofill-live.sh` +
  `scripts/ios-autofill-live.mjs`, `ios/DreamshiftUITests/AutoFillLiveTests.swift`): the real app and extension in
  Safari on the simulator against a test instance (free vault, two accounts on accounts.example.com, one with TOTP,
  plus a bank login for the vault's "Move to a protected vault…" hint), paired by `-demoPair`; Face ID by notifyutil
  (`BiometricKit_Sim.pearl.match`); iOS Settings › AutoFill & Passwords; checks the keyboard bar, the lists, the 90 s
  grant (Dreamshift's own Face ID counted in the extension's log, `/extlog`, since iOS 26 asks its own Face ID before
  Safari fills a provider's password), the live code, Face ID again after the 90 s (a second code page,
  `/code-again`: the code is filled first, since Safari sends a code form on by itself) and the switches reaching the
  server. The simulator cannot make a Face ID-guarded Secure Enclave
  key (LocalAuthentication -1020), so `-simEnclave 1` keeps the phone's keys in software there
  (`ios/Dreamshift/DeviceKey.swift`, Debug simulator builds only; Face ID is still asked before each use).
