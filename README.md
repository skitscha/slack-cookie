# slack-cookie

Finds and decrypts the Slack desktop app's session cookies (`d` and `d-s`) **and**
extracts each workspace's `xoxc-` web token, on **macOS**, **Windows**, and **Linux**.
Prints a ready-to-use `Cookie:` header and a sample authenticated `curl` per workspace.

The Slack desktop app is Electron/Chromium, so credentials live where Chromium keeps
them:

- **Cookies** — an encrypted SQLite store (`Cookies`).
  - macOS: AES-128-CBC, key via PBKDF2 (1003 iters) from the "Slack Safe Storage"
    Keychain entry.
  - Windows: AES-256-GCM, master key from `Local State` protected by DPAPI (user-scoped).
  - Linux: AES-128-CBC, key via PBKDF2 (1 iter); `v10` uses the hardcoded `peanuts`
    password, `v11` uses the secret from the OS keyring (via `secret-tool`).
- **Tokens** — the `xoxc-` token sits in the app's `localStorage`, stored in a LevelDB
  database under `localConfig_v2` → `teams`.

## Install

```bash
npm install
```

## Run

```bash
npm start
```

Output:

```
# Cookies
d=xoxd-...
d-s=1733...

Cookie: d=xoxd-...; d-s=1733...

# Workspace tokens (xoxc)
Acme (https://acme.slack.com/)
  token: xoxc-...
  curl -H 'Cookie: d=...; d-s=...' -F token=xoxc-... https://acme.slack.com/api/auth.test
```

## Notes

- **Quit Slack first.** Both the cookie SQLite DB and the LevelDB token store can be
  locked while the app is running (LevelDB is single-process).
- macOS prompts for Keychain access on first run — choose "Always Allow".
- Windows DPAPI is user-scoped: run as the same user signed into Slack.
- Linux `v11` cookies need `secret-tool` (libsecret) and an unlocked keyring. The
  libsecret attribute name can vary by build; adjust the lookup in `getLinuxKey` if it
  comes up empty.
- `xoxc-` + `xoxd-` together are what Slack's web endpoints expect (plus a matching
  `User-Agent`). The cookie alone won't authenticate `api.slack.com`.
- If Slack adopts Chromium's app-bound encryption (`v20` prefix), the current paths
  will throw — a separate branch would be needed.

## Credit

The `xoxc` LevelDB extraction and the Linux approach are modeled on
[hraftery/slacktokens](https://github.com/hraftery/slacktokens) (Python, GPL-3.0).
