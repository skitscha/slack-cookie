# slack-cookie

Finds and decrypts the Slack desktop app's session cookies (`d` and `d-s`) and
extracts each workspace's `xoxc-` web token, on **macOS**, **Windows**, and **Linux**.

Designed to be consumed as a library (e.g. by an MCP server): a single cached entry
point so repeated calls don't re-hit the OS Keychain/keyring.

## Install

```bash
npm install
npm run build   # emits dist/
```

## Library usage

```ts
import { getSlackCredentials, getWorkspaceCredentials } from "slack-cookie";

// All workspaces
const creds = await getSlackCredentials();
// {
//   cookies: { d: "xoxd-...", "d-s": "1733..." },
//   cookieHeader: "d=xoxd-...; d-s=1733...",
//   teams: [{ url, name, token: "xoxc-..." }],
//   fetchedAt: 1733600000000
// }

// One workspace (the usual MCP case) — matches by name, host, or URL.
// Throws a helpful error (listing available workspaces) on no / ambiguous match.
const ws = await getWorkspaceCredentials("acme");
// { cookies, cookieHeader, team: { url, name, token }, fetchedAt }
```

Options (both functions share these; `getSlackCredentials` also accepts `team`):

```ts
getSlackCredentials({
  cache: true,          // reuse the in-process result (default true)
  ttlMs: 12 * 3600_000, // re-fetch after this age (default 12h)
  forceRefresh: false,  // ignore cache and read fresh
  diskCache: false,     // true | "/path.json" to persist across restarts (plaintext, mode 600)
  team: "acme",         // narrow `teams` to matching workspace(s)
});
```

Both pull from the **same shared cache**, so querying different workspaces still only
reads the Keychain once per `ttlMs`.

Other exports: `getCookies()`, `getTokens()`, `clearCache()`, `grantKeychainAccess()`.

## CLI

```bash
npm start                    # print cookies + tokens (all workspaces)
npm start -- --team acme     # just the "acme" workspace
npm start -- --team acme --json
npm start -- --json          # machine-readable
npm start -- --disk-cache    # persist to ~/.cache/slack-cookie/credentials.json
npm run grant                # macOS: stop the Keychain prompt (one-time)
```

## Avoiding the macOS Keychain prompt

Two layers, both in code:

1. **Caching.** `getSlackCredentials()` memoizes in-process, so a long-running MCP
   hits the Keychain at most once per `ttlMs` — not once per tool call. (The cookie
   read itself was also reduced to a single Keychain access, not one per cookie.)
2. **One-time grant (the "grant all" switch).** macOS prompts because the `security`
   CLI isn't on the Keychain item's partition list. The partition `apple-tool:,apple:`
   whitelists all Apple-signed tools (including `security`). Run once at setup:

   ```bash
   npm run grant
   # equivalently:
   security set-generic-password-partition-list -S "apple-tool:,apple:" -s "Slack Safe Storage"
   ```

   It asks for your login-keychain password **once**; afterwards reads don't prompt.
   macOS requires authorization to change an item's ACL, so there's no zero-password
   option — but you can run it non-interactively by supplying the password in code:

   ```ts
   import { grantKeychainAccess } from "slack-cookie";
   grantKeychainAccess({ password: loginKeychainPassword }); // from your own setup UI
   ```

   (A password passed this way is briefly visible in the process list.)

## How it works

- **Cookies** — encrypted SQLite store (`Cookies`).
  - macOS: AES-128-CBC, key via PBKDF2 (1003 iters) from the "Slack Safe Storage" Keychain item.
  - Windows: AES-256-GCM, master key from `Local State`, DPAPI-unprotected (user-scoped).
  - Linux: AES-128-CBC, PBKDF2 (1 iter); `v10` → `peanuts`, `v11` → keyring via `secret-tool`.
- **Tokens** — `xoxc-` token from the app's localStorage LevelDB (`localConfig_v2` → `teams`).

## Notes

- **Slack can stay open** — the token read falls back to a throwaway copy of the LevelDB
  store if the live one is locked by a running Slack. If the cookie SQLite read ever errors
  on a lock, quit Slack (or copy the `Cookies` file) and retry.
- Windows DPAPI is user-scoped: run as the same user signed into Slack.
- Linux `v11` needs `secret-tool` (libsecret) and an unlocked keyring; the libsecret
  attribute name can vary by build.
- `xoxc-` + `xoxd-` together are what Slack's web endpoints expect (plus a matching
  `User-Agent`); the cookie alone won't authenticate `api.slack.com`.
- If Slack adopts Chromium's app-bound encryption (`v20` prefix), new handling is needed.

## Credit

The `xoxc` LevelDB extraction and Linux approach are modeled on
[hraftery/slacktokens](https://github.com/hraftery/slacktokens) (Python, GPL-3.0).
