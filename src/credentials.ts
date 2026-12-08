import { execFileSync } from "node:child_process";
import { pbkdf2Sync, createDecipheriv } from "node:crypto";
import { homedir, tmpdir } from "node:os";
import { join, basename } from "node:path";
import {
  readFileSync,
  existsSync,
  writeFileSync,
  mkdirSync,
  mkdtempSync,
  cpSync,
  rmSync,
  statSync,
  chmodSync,
} from "node:fs";
import Database from "better-sqlite3";
import { ClassicLevel } from "classic-level";

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------
export interface Team {
  url: string;
  name: string;
  token: string; // xoxc-...
}

export interface SlackCredentials {
  cookies: Record<string, string>; // d, d-s
  cookieHeader: string; // "d=...; d-s=..."
  teams: Team[];
  fetchedAt: number; // epoch ms
}

/** Credentials scoped to a single workspace — the shape an MCP tool usually wants. */
export interface WorkspaceCredentials {
  cookies: Record<string, string>;
  cookieHeader: string;
  team: Team; // url, name, xoxc token
  fetchedAt: number;
}

export interface GetCredentialsOptions {
  /** Reuse an in-process result instead of re-reading the OS stores. Default true. */
  cache?: boolean;
  /** Re-fetch once a cached result is older than this. Default 12h. */
  ttlMs?: number;
  /** Ignore any cached value and read fresh. Default false. */
  forceRefresh?: boolean;
  /**
   * Persist the result to disk so it survives process restarts.
   * `true` uses the default path (~/.cache/slack-cookie/credentials.json),
   * a string uses that path, `false` disables. Default false.
   *
   * NOTE: the file contains your live session secrets in plaintext (mode 600).
   */
  diskCache?: boolean | string;
  /**
   * Return only the workspace matching this string (case-insensitive match
   * against the workspace name, host, or full URL). When set, `teams` in the
   * result is narrowed to the matches.
   */
  team?: string;
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------
function slackDataDir(): string {
  if (process.platform === "darwin") {
    const direct = join(homedir(), "Library/Application Support/Slack");
    const appStore = join(
      homedir(),
      "Library/Containers/com.tinyspeck.slackmacgap/Data/Library/Application Support/Slack"
    );
    return !existsSync(direct) && existsSync(appStore) ? appStore : direct;
  }
  if (process.platform === "win32") return join(process.env.APPDATA!, "Slack");
  if (process.platform === "linux") return join(homedir(), ".config", "Slack");
  throw new Error(`Unsupported platform: ${process.platform}`);
}

const cookieDbPath = () => join(slackDataDir(), "Cookies");
const localStatePath = () => join(slackDataDir(), "Local State");
const leveldbPath = () => join(slackDataDir(), "Local Storage", "leveldb");

function defaultDiskCachePath(): string {
  const base =
    process.env.XDG_CACHE_HOME || join(homedir(), ".cache");
  return join(base, "slack-cookie", "credentials.json");
}

// ---------------------------------------------------------------------------
// Key retrieval (resolved once per fetch, not once per cookie)
// ---------------------------------------------------------------------------
const SALT = "saltysalt";
const deriveKey = (password: string, iterations: number, keyLen = 16): Buffer =>
  pbkdf2Sync(password, SALT, iterations, keyLen, "sha1");

function getMacKey(): Buffer {
  // Match by service only — the account label is not reliably "Slack".
  let password: string;
  try {
    password = execFileSync("security", [
      "find-generic-password", "-w", "-s", "Slack Safe Storage",
    ]).toString().trim();
  } catch {
    throw new Error(
      'Could not read the "Slack Safe Storage" Keychain item. If a password ' +
        "prompt appeared, click \"Always Allow\", or run grantKeychainAccess() once " +
        "to stop the prompts (see README)."
    );
  }
  return deriveKey(password, 1003);
}

function getWinKey(): Buffer {
  const localState = JSON.parse(readFileSync(localStatePath(), "utf8"));
  const encryptedKey = Buffer.from(localState.os_crypt.encrypted_key, "base64");
  const dpapiBlob = encryptedKey.subarray(5); // strip "DPAPI" prefix
  const ps = `
    Add-Type -AssemblyName System.Security
    $b = [Convert]::FromBase64String('${dpapiBlob.toString("base64")}')
    $d = [System.Security.Cryptography.ProtectedData]::Unprotect($b, $null, 'CurrentUser')
    [Convert]::ToBase64String($d)
  `;
  const out = execFileSync("powershell", [
    "-NoProfile", "-NonInteractive", "-Command", ps,
  ]).toString().trim();
  return Buffer.from(out, "base64");
}

function getLinuxKey(version: string): Buffer {
  if (version === "v10") return deriveKey("peanuts", 1);
  try {
    const password = execFileSync("secret-tool", [
      "lookup", "application", "Slack",
    ]).toString();
    return deriveKey(password, 1);
  } catch {
    throw new Error(
      "Could not read the Slack keyring secret (v11 cookie). Ensure 'secret-tool' " +
        "is installed and the keyring is unlocked."
    );
  }
}

/**
 * Returns a function that yields the AES key for a given cookie version,
 * computing (and thus prompting) at most once per version.
 */
function makeKeyResolver(): (version: string) => Buffer {
  const cache = new Map<string, Buffer>();
  return (version: string): Buffer => {
    const memoKey = process.platform === "linux" ? version : "_";
    let key = cache.get(memoKey);
    if (!key) {
      if (process.platform === "darwin") key = getMacKey();
      else if (process.platform === "win32") key = getWinKey();
      else if (process.platform === "linux") key = getLinuxKey(version);
      else throw new Error(`Unsupported platform: ${process.platform}`);
      cache.set(memoKey, key);
    }
    return key;
  };
}

// ---------------------------------------------------------------------------
// Cookie decryption
// ---------------------------------------------------------------------------
function decryptCbc(payload: Buffer, key: Buffer): Buffer {
  const iv = Buffer.alloc(16, 0x20); // 16 spaces
  const decipher = createDecipheriv("aes-128-cbc", key, iv);
  decipher.setAutoPadding(false);
  let out = Buffer.concat([decipher.update(payload), decipher.final()]);
  const pad = out[out.length - 1];
  if (pad > 0 && pad <= 16) out = out.subarray(0, out.length - pad);
  return out;
}

function decryptGcm(encrypted: Buffer, key: Buffer): Buffer {
  const nonce = encrypted.subarray(3, 15);
  const tag = encrypted.subarray(encrypted.length - 16);
  const ciphertext = encrypted.subarray(15, encrypted.length - 16);
  const decipher = createDecipheriv("aes-256-gcm", key, nonce);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

function decryptCookie(
  encrypted: Buffer,
  resolveKey: (version: string) => Buffer,
  expectedPrefix?: string
): string {
  const version = encrypted.subarray(0, 3).toString();
  const key = resolveKey(version);
  let raw: Buffer;

  if (process.platform === "win32") {
    if (version !== "v10") throw new Error(`Unexpected version on Windows: ${version}`);
    raw = decryptGcm(encrypted, key);
  } else {
    if (version !== "v10" && version !== "v11") {
      throw new Error(`Unexpected cookie version: ${version}`);
    }
    raw = decryptCbc(encrypted.subarray(3), key);
  }

  let text = raw.toString("utf8");
  if (expectedPrefix) {
    const marker = text.indexOf(expectedPrefix); // trim any domain-hash prefix
    if (marker > 0) text = text.slice(marker);
  }
  return text;
}

/** Read and decrypt the `d` / `d-s` cookies. One Keychain hit total. */
export function getCookies(): Record<string, string> {
  const resolveKey = makeKeyResolver();
  const db = new Database(cookieDbPath(), { readonly: true });
  const rows = db
    .prepare("SELECT name, encrypted_value FROM cookies WHERE name IN ('d', 'd-s')")
    .all() as { name: string; encrypted_value: Buffer }[];
  db.close();

  const cookies: Record<string, string> = {};
  for (const row of rows) {
    const prefix = row.name === "d" ? "xoxd-" : undefined;
    cookies[row.name] = decryptCookie(row.encrypted_value, resolveKey, prefix);
  }
  return cookies;
}

// ---------------------------------------------------------------------------
// xoxc token extraction (localStorage LevelDB)
// ---------------------------------------------------------------------------
function decodeValue(buf: Buffer): string {
  const body = buf.subarray(1); // strip 1-byte encoding prefix
  let nul = 0;
  for (const b of body) if (b === 0) nul++;
  return nul > body.length / 4 ? body.toString("utf16le") : body.toString("utf8");
}

function openLevelDb(dir: string): Promise<ClassicLevel<Buffer, Buffer>> {
  const db = new ClassicLevel<Buffer, Buffer>(dir, {
    keyEncoding: "buffer",
    valueEncoding: "buffer",
    createIfMissing: false,
  });
  return db.open().then(() => db);
}

/**
 * Read each workspace's xoxc token from the app's LevelDB store.
 *
 * LevelDB is single-process: while Slack is running it holds the directory
 * lock, so opening the live directory throws LEVEL_LOCKED. We always read from
 * a throwaway copy instead — the `LOCK` file is filtered out of the copy so
 * LevelDB can take a fresh lock on it — which works whether or not Slack is
 * running and never mutates the original.
 */
export async function getTokens(): Promise<Team[]> {
  const dir = leveldbPath();
  if (!existsSync(dir)) {
    throw new Error(
      `Slack localStorage LevelDB not found at:\n  ${dir}\n` +
        "Is the Slack desktop app installed and signed in?"
    );
  }

  const tempDir = mkdtempSync(join(tmpdir(), "slack-ls-"));
  try {
    // Copy everything except the LOCK file (and LOG, which is just text).
    cpSync(dir, tempDir, {
      recursive: true,
      filter: (src) => {
        const name = basename(src);
        return name !== "LOCK" && name !== "LOG";
      },
    });

    let db: ClassicLevel<Buffer, Buffer>;
    try {
      db = await openLevelDb(tempDir);
    } catch (err) {
      throw new Error(
        "Opened a copy of the Slack LevelDB but it still failed: " +
          (err as Error).message +
          "\nIf this is LEVEL_LOCKED, an earlier run may be mid-read; otherwise the " +
          "store may be mid-write — fully quit Slack (⌘Q from the menu bar) and retry."
      );
    }

    try {
      let configValue: Buffer | undefined;
      for await (const [key, value] of db.iterator()) {
        if (key.toString("latin1").includes("localConfig_v2")) {
          configValue = value;
          break;
        }
      }
      if (!configValue) throw new Error("localConfig_v2 not found — is Slack signed in?");
      const config = JSON.parse(decodeValue(configValue));
      return Object.values<any>(config.teams ?? {}).map((t) => ({
        url: t.url,
        name: t.name,
        token: t.token,
      }));
    } finally {
      await db.close();
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// Cached, high-level entry point (the API an MCP should call)
// ---------------------------------------------------------------------------
let memo: SlackCredentials | null = null;

function readDiskCache(path: string, ttlMs: number): SlackCredentials | null {
  try {
    if (!existsSync(path)) return null;
    if (Date.now() - statSync(path).mtimeMs > ttlMs) return null;
    return JSON.parse(readFileSync(path, "utf8")) as SlackCredentials;
  } catch {
    return null;
  }
}

function writeDiskCache(path: string, creds: SlackCredentials): void {
  mkdirSync(join(path, ".."), { recursive: true });
  writeFileSync(path, JSON.stringify(creds), { mode: 0o600 });
  chmodSync(path, 0o600); // enforce even if the file pre-existed
}

/** Load the full, unfiltered credential set from cache/disk/OS stores. */
async function loadFull(opts: GetCredentialsOptions): Promise<SlackCredentials> {
  const {
    cache = true,
    ttlMs = 12 * 60 * 60 * 1000,
    forceRefresh = false,
    diskCache = false,
  } = opts;

  const diskPath =
    diskCache === true ? defaultDiskCachePath() : diskCache || undefined;

  if (!forceRefresh && cache) {
    if (memo && Date.now() - memo.fetchedAt < ttlMs) return memo;
    if (diskPath) {
      const onDisk = readDiskCache(diskPath, ttlMs);
      if (onDisk) return (memo = onDisk);
    }
  }

  const cookies = getCookies();
  if (!cookies["d"]) {
    throw new Error("No 'd' cookie found. Is the Slack desktop app signed in?");
  }
  let teams: Team[] = [];
  try {
    teams = await getTokens();
  } catch {
    // tokens are best-effort; the cookie is the core credential
  }

  const creds: SlackCredentials = {
    cookies,
    cookieHeader: Object.entries(cookies)
      .map(([k, v]) => `${k}=${v}`)
      .join("; "),
    teams,
    fetchedAt: Date.now(),
  };

  if (cache) memo = creds;
  if (diskPath) {
    try {
      writeDiskCache(diskPath, creds);
    } catch {
      /* non-fatal */
    }
  }
  return creds;
}

/** True if `team` matches this workspace by name, host, or full URL (case-insensitive). */
function teamMatches(t: Team, team: string): boolean {
  const q = team.toLowerCase();
  return (
    (t.name ?? "").toLowerCase() === q ||
    (t.name ?? "").toLowerCase().includes(q) ||
    (t.url ?? "").toLowerCase().includes(q)
  );
}

/**
 * Fetch Slack credentials, reusing an in-process (and optionally on-disk)
 * cache so repeated calls don't re-hit the OS Keychain/keyring. Pass
 * `team` to narrow `teams` to a single workspace.
 */
export async function getSlackCredentials(
  opts: GetCredentialsOptions = {}
): Promise<SlackCredentials> {
  const full = await loadFull(opts);
  if (!opts.team) return full;
  return { ...full, teams: full.teams.filter((t) => teamMatches(t, opts.team!)) };
}

/**
 * Fetch credentials for exactly one workspace — the convenient shape for a
 * per-workspace MCP tool. Throws a helpful error (listing available
 * workspaces) if `team` matches zero or more than one.
 */
export async function getWorkspaceCredentials(
  team: string,
  opts: Omit<GetCredentialsOptions, "team"> = {}
): Promise<WorkspaceCredentials> {
  const full = await loadFull(opts);
  const matches = full.teams.filter((t) => teamMatches(t, team));
  const available = full.teams.map((t) => `${t.name} (${t.url})`).join(", ") || "none";

  if (matches.length === 0) {
    throw new Error(`No workspace matched "${team}". Available: ${available}`);
  }
  if (matches.length > 1) {
    const hit = matches.map((t) => `${t.name} (${t.url})`).join(", ");
    throw new Error(`"${team}" matched multiple workspaces: ${hit}. Be more specific.`);
  }

  return {
    cookies: full.cookies,
    cookieHeader: full.cookieHeader,
    team: matches[0],
    fetchedAt: full.fetchedAt,
  };
}

/** Clear the in-process cache (does not touch any disk cache). */
export function clearCache(): void {
  memo = null;
}

// ---------------------------------------------------------------------------
// One-time setup: stop macOS from prompting for Keychain access
// ---------------------------------------------------------------------------
export interface GrantOptions {
  /**
   * Login-keychain password. If given, the grant runs non-interactively
   * (passed to `security -k`). If omitted, macOS prompts for it once.
   * NOTE: a value here is briefly visible in the process list (ps).
   */
  password?: string;
  /** Partition list to grant. Default "apple-tool:,apple:" (all Apple-signed tools). */
  partitions?: string;
  /** Narrow to a specific account if several "Slack Safe Storage" items exist. */
  account?: string;
}

/**
 * Adds Apple-signed tools (including the `security` CLI) to the
 * "Slack Safe Storage" item's partition list, so subsequent reads don't
 * prompt. This is the "grant all (tools)" switch.
 *
 * macOS requires authorization to change an item's ACL, so this prompts once
 * for the login-keychain password — unless you pass `password` to run it
 * non-interactively. No-op off macOS. Run once at MCP install/setup time.
 */
export function grantKeychainAccess(opts: GrantOptions = {}): void {
  if (process.platform !== "darwin") return;
  const { password, partitions = "apple-tool:,apple:", account } = opts;
  const args = ["set-generic-password-partition-list", "-S", partitions, "-s", "Slack Safe Storage"];
  if (account) args.push("-a", account);
  if (password !== undefined) args.push("-k", password);
  execFileSync("security", args, { stdio: password !== undefined ? "pipe" : "inherit" });
}
