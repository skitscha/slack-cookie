import { getSlackCredentials, grantKeychainAccess } from "./credentials.js";

async function main(): Promise<void> {
  const args = process.argv.slice(2);

  if (args.includes("grant")) {
    grantKeychainAccess();
    console.error("Keychain access granted (or not applicable on this OS).");
    return;
  }

  const creds = await getSlackCredentials({
    forceRefresh: args.includes("--no-cache"),
    diskCache: args.includes("--disk-cache"),
  });

  if (args.includes("--json")) {
    console.log(JSON.stringify(creds, null, 2));
    return;
  }

  console.log("# Cookies");
  for (const [name, value] of Object.entries(creds.cookies)) {
    console.log(`${name}=${value}`);
  }
  console.log("\nCookie: " + creds.cookieHeader);

  if (creds.teams.length) {
    console.log("\n# Workspace tokens (xoxc)");
    for (const t of creds.teams) {
      console.log(`${t.name} (${t.url})`);
      console.log(`  token: ${t.token}`);
      console.log(
        `  curl -H 'Cookie: ${creds.cookieHeader}' -F token=${t.token} ${t.url}api/auth.test`
      );
    }
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
