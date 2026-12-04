import { execFileSync } from "node:child_process";
import { pbkdf2Sync, createDecipheriv } from "node:crypto";
import { homedir } from "node:os";
import { join } from "node:path";
import { readFileSync } from "node:fs";
import Database from "better-sqlite3";

// ---- Paths ----
function cookieDbPath(): string {
  if (process.platform === "darwin") {
    return join(homedir(), "Library/Application Support/Slack/Cookies");
  }
  if (process.platform === "win32") {
    return join(process.env.APPDATA!, "Slack", "Cookies");
  }
  throw new Error(`Unsupported platform: ${process.platform}`);
}

// ---- Key retrieval ----
function getMacKey(): Buffer {
  const password = execFileSync("security", [
    "find-generic-password", "-w",
    "-s", "Slack Safe Storage",
    "-a", "Slack",
  ]).toString().trim();
  // PBKDF2: salt "saltysalt", 1003 iters, SHA-1, 16-byte key
  return pbkdf2Sync(password, "saltysalt", 1003, 16, "sha1");
}

function getWinKey(): Buffer {
  const localState = JSON.parse(
    readFileSync(join(process.env.APPDATA!, "Slack", "Local State"), "utf8")
  );
  const encryptedKey = Buffer.from(localState.os_crypt.encrypted_key, "base64");
  // Strip the "DPAPI" prefix (5 bytes), then unprotect via DPAPI
  const dpapiBlob = encryptedKey.subarray(5);

  const ps = `
    Add-Type -AssemblyName System.Security
    $b = [Convert]::FromBase64String('${dpapiBlob.toString("base64")}')
    $d = [System.Security.Cryptography.ProtectedData]::Unprotect($b, $null, 'CurrentUser')
    [Convert]::ToBase64String($d)
  `;
  const out = execFileSync("powershell", [
    "-NoProfile", "-NonInteractive", "-Command", ps,
  ]).toString().trim();
  return Buffer.from(out, "base64"); // 32-byte AES-256 key
}

// ---- Decryption ----
function decryptMac(encrypted: Buffer, key: Buffer): Buffer {
  const payload = encrypted.subarray(3); // strip "v10"
  const iv = Buffer.alloc(16, 0x20);     // 16 spaces
  const decipher = createDecipheriv("aes-128-cbc", key, iv);
  decipher.setAutoPadding(false);
  let out = Buffer.concat([decipher.update(payload), decipher.final()]);
  const pad = out[out.length - 1];
  if (pad > 0 && pad <= 16) out = out.subarray(0, out.length - pad);
  return out;
}

function decryptWin(encrypted: Buffer, key: Buffer): Buffer {
  // v10 | 12-byte nonce | ciphertext | 16-byte GCM tag
  const nonce = encrypted.subarray(3, 15);
  const tag = encrypted.subarray(encrypted.length - 16);
  const ciphertext = encrypted.subarray(15, encrypted.length - 16);
  const decipher = createDecipheriv("aes-256-gcm", key, nonce);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

function decrypt(encrypted: Buffer, key: Buffer, expectedPrefix?: string): string {
  const version = encrypted.subarray(0, 3).toString();
  if (version !== "v10") {
    throw new Error(`Unexpected cookie encryption version: ${version}`);
  }
  const raw =
    process.platform === "win32"
      ? decryptWin(encrypted, key)
      : decryptMac(encrypted, key);

  // Newer Chromium prepends a 32-byte SHA256 domain hash; trim to the prefix.
  let text = raw.toString("utf8");
  if (expectedPrefix) {
    const marker = text.indexOf(expectedPrefix);
    if (marker > 0) text = text.slice(marker);
  }
  return text;
}

// ---- Main ----
function main(): void {
  const key = process.platform === "win32" ? getWinKey() : getMacKey();
  const db = new Database(cookieDbPath(), { readonly: true });

  const rows = db
    .prepare("SELECT name, host_key, encrypted_value FROM cookies WHERE name IN ('d', 'd-s')")
    .all() as { name: string; host_key: string; encrypted_value: Buffer }[];
  db.close();

  const cookies: Record<string, string> = {};
  for (const row of rows) {
    const prefix = row.name === "d" ? "xoxd-" : undefined;
    cookies[row.name] = decrypt(row.encrypted_value, key, prefix);
  }

  if (!cookies["d"]) {
    console.error("No 'd' cookie found. Is the Slack desktop app installed/signed in?");
    return;
  }

  for (const [name, value] of Object.entries(cookies)) {
    console.log(`${name}=${value}`);
  }

  const header = Object.entries(cookies)
    .map(([name, value]) => `${name}=${value}`)
    .join("; ");
  console.log("\nCookie: " + header);
}

main();
