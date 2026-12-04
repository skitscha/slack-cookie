# slack-cookie

Finds and decrypts the Slack desktop app's session cookies (`d` and `d-s`) on
**macOS** and **Windows**, and prints a ready-to-use `Cookie:` header.

The Slack desktop app is Electron/Chromium, so cookies are stored and encrypted
the same way Chrome does it:

- **macOS** — AES-128-CBC, key derived via PBKDF2 from the "Slack Safe Storage"
  entry in the login Keychain.
- **Windows** — AES-256-GCM, master key stored in `Local State` and protected by
  DPAPI (user-scoped).

## Install

```bash
npm install
```

## Run

```bash
npm start
```

## Notes

- Quit Slack first to avoid a locked cookie database (or copy the `Cookies` file
  and point the script at the copy).
- macOS prompts for Keychain access on first run — choose "Always Allow".
- Windows DPAPI is user-scoped, so run as the same user signed into Slack.
- The `d` + `d-s` pair is what Slack's web endpoints expect, alongside a matching
  `User-Agent` and (for most `api.slack.com` calls) an `xoxc-` web token.
- If Slack adopts Chromium's app-bound encryption (`v20` prefix), the `v10` path
  will throw.
