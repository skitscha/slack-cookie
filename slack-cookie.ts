import { execFileSync } from "node:child_process";
import { pbkdf2Sync, createDecipheriv } from "node:crypto";
import { homedir } from "node:os";
import { join } from "node:path";
import { readFileSync, existsSync } from "node:fs";
import Database from "better-sqlite3";
import { ClassicLevel } from "classic-level";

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

// ---------------------------------------------------------------------------
// Key retrieval
// ---------------------------------------------------------------------------
const SALT = "saltysalt";

function deriveKey(password: string, iterations: number, keyLen = 16): Buffer {
  return pbkdf2Sync(password, SALT, iterations, keyLen, "sha1");
}

// macOS: PBKDF2(keychain password, 1003 iters) -> AES-128 key
function getMacKey(): Buffer {
  // Match by service only. The account label on the "Slack Safe Storage"
  // Keychain item is not reliably "Slack", so filtering on -a can miss it.
  let password: string;
  try {
    password = execFileSync("security", [
      "find-generic-password", "-w",
      "-s", "Slack Safe Storage",
    ]).toString().trim();
  } catch {
    throw new Error(
      'Could not find the "Slack Safe Storage" item in your Keychain. ' +
        'Verify with:  security find-generic-password -s "Slack Safe Storage"  ' +
        "— or open Keychain Access, search \"Slack\", and check the exact item name."
    );
  }
  return deriveKey(password, 1003);
}

// Windows: 32-byte AES-256 key from Local State, DPAPI-unprotected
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

// Linux: PBKDF2(password, 1 iter). v10 -> hardcoded "peanuts"; v11 -> OS keyring.
function getLinuxKey(version: string): Buffer {
  if (version === "v10") return deriveKey("peanuts", 1);
  // v11: real secret lives in the Secret Service (GNOME Keyring / KWallet).
  // The libsecret attribute name can vary by distro/build; adjust if needed.
  try {
    const password = execFileSync("secret-tool", [
      "lookup", "application", "Slack",
    ]).toString();
    return deriveKey(password, 1);
  } catch {
    throw new Error(
      "Could not read the Slack keyring secret (v11 cookie). Ensure 'secret-tool' " +
        "is installed and the keyring is unlocked, or export the 'Slack Safe Storage' " +
        "password manually."
    );
  }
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
  // v10 | 12-byte nonce | ciphertext | 16-byte tag
  const nonce = encrypted.subarray(3, 15);
  const tag = encrypted.subarray(encrypted.length - 16);
  const ciphertext = encrypted.subarray(15, encrypted.length - 16);
  const decipher = createDecipheriv("aes-256-gcm", key, nonce);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

function decryptCookie(encrypted: Buffer, expectedPrefix?: string): string {
  const version = encrypted.subarray(0, 3).toString();
  let raw: Buffer;

  if (process.platform === "win32") {
    if (version !== "v10") throw new Error(`Unexpected version on Windows: ${version}`);
    raw = decryptGcm(encrypted, getWinKey());
  } else if (process.platform === "darwin") {
    if (version !== "v10") throw new Error(`Unexpected version on macOS: ${version}`);
    raw = decryptCbc(encrypted.subarray(3), getMacKey());
  } else if (process.platform === "linux") {
    if (version !== "v10" && version !== "v11") {
      throw new Error(`Unexpected version on Linux: ${version}`);
    }
    raw = decryptCbc(encrypted.subarray(3), getLinuxKey(version));
  } else {
    throw new Error(`Unsupported platform: ${process.platform}`);
  }

  // Newer Chromium prepends a 32-byte SHA256 domain hash; trim to the prefix.
  let text = raw.toString("utf8");
  if (expectedPrefix) {
    const marker = text.indexOf(expectedPrefix);
    if (marker > 0) text = text.slice(marker);
  }
  return text;
}

function getCookies(): Record<string, string> {
  const db = new Database(cookieDbPath(), { readonly: true });
  const rows = db
    .prepare("SELECT name, encrypted_value FROM cookies WHERE name IN ('d', 'd-s')")
    .all() as { name: string; encrypted_value: Buffer }[];
  db.close();

  const cookies: Record<string, string> = {};
  for (const row of rows) {
    const prefix = row.name === "d" ? "xoxd-" : undefined;
    cookies[row.name] = decryptCookie(row.encrypted_value, prefix);
  }
  return cookies;
}

// ---------------------------------------------------------------------------
// xoxc token extraction (from the app's localStorage LevelDB)
// ---------------------------------------------------------------------------
interface Team {
  url: string;
  name: string;
  token: string;
}

// Chromium localStorage values carry a 1-byte encoding prefix; the body is
// either UTF-8 or UTF-16LE. Guess from NUL-byte density.
function decodeValue(buf: Buffer): string {
  const body = buf.subarray(1);
  let nul = 0;
  for (const b of body) if (b === 0) nul++;
  return nul > body.length / 4 ? body.toString("utf16le") : body.toString("utf8");
}

async function getTokens(): Promise<Team[]> {
  const db = new ClassicLevel<Buffer, Buffer>(leveldbPath(), {
    keyEncoding: "buffer",
    valueEncoding: "buffer",
    createIfMissing: false,
  });
  await db.open();
  try {
    let configValue: Buffer | undefined;
    for await (const [key, value] of db.iterator()) {
      if (key.toString("latin1").includes("localConfig_v2")) {
        configValue = value;
        break;
      }
    }
    if (!configValue) {
      throw new Error("localConfig_v2 not found — is Slack signed in?");
    }
    const config = JSON.parse(decodeValue(configValue));
    return Object.values<any>(config.teams ?? {}).map((t) => ({
      url: t.url,
      name: t.name,
      token: t.token,
    }));
  } finally {
    await db.close();
  }
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------
async function main(): Promise<void> {
  const cookies = getCookies();
  if (!cookies["d"]) {
    console.error("No 'd' cookie found. Is the Slack desktop app installed/signed in?");
    return;
  }

  const cookieHeader = Object.entries(cookies)
    .map(([name, value]) => `${name}=${value}`)
    .join("; ");

  console.log("# Cookies");
  for (const [name, value] of Object.entries(cookies)) console.log(`${name}=${value}`);
  console.log("\nCookie: " + cookieHeader);

  // Tokens (optional — requires reading the LevelDB store)
  try {
    const teams = await getTokens();
    console.log("\n# Workspace tokens (xoxc)");
    for (const t of teams) {
      console.log(`${t.name} (${t.url})`);
      console.log(`  token: ${t.token}`);
      // A ready-to-use authenticated request pairs the xoxc token with the cookie:
      console.log(`  curl -H 'Cookie: ${cookieHeader}' -F token=${t.token} ${t.url}api/auth.test`);
    }
  } catch (err) {
    console.error("\n(token extraction skipped: " + (err as Error).message + ")");
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
