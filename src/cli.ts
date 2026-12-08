import {
  getSlackCredentials,
  getWorkspaceCredentials,
  grantKeychainAccess,
  type Team,
} from "./credentials.js";

function flagValue(args: string[], name: string): string | undefined {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);

  if (args.includes("grant")) {
    grantKeychainAccess();
    console.error("Keychain access granted (or not applicable on this OS).");
    return;
  }

  const common = {
    forceRefresh: args.includes("--no-cache"),
    diskCache: args.includes("--disk-cache"),
  };
  const team = flagValue(args, "--team");

  // Single-workspace mode
  if (team) {
    const ws = await getWorkspaceCredentials(team, common);
    if (args.includes("--json")) {
      console.log(JSON.stringify(ws, null, 2));
      return;
    }
    console.log("Cookie: " + ws.cookieHeader);
    console.log(`\n${ws.team.name} (${ws.team.url})`);
    console.log(`  token: ${ws.team.token}`);
    console.log(
      `  curl -H 'Cookie: ${ws.cookieHeader}' -F token=${ws.team.token} ${ws.team.url}api/auth.test`
    );
    return;
  }

  // All-workspaces mode
  const creds = await getSlackCredentials(common);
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
    for (const t of creds.teams as Team[]) {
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
