import { randomBytes } from "node:crypto";
import readline from "node:readline/promises";
import { stdin as input, stdout as output } from "node:process";
import { generateTotpSecret } from "../src/core/totp";
import { hashPassword } from "../src/lib/auth";

function getFlagPassword(args: string[]): string | null {
  for (const arg of args) {
    if (arg.startsWith("--password=")) {
      return arg.slice("--password=".length);
    }
  }
  return null;
}

async function promptForPassword(): Promise<string> {
  const rl = readline.createInterface({ input, output });
  try {
    const password = await rl.question(
      "Enter new Admin Master Passphrase (min 12 chars recommended): "
    );
    return password.trim();
  } finally {
    rl.close();
  }
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  let password = getFlagPassword(args);

  if (!password) {
    password = await promptForPassword();
  }

  if (!password || password.length < 8) {
    console.error(
      "ERROR: Master Passphrase must be at least 8 characters long (12+ recommended)."
    );
    process.exit(1);
  }

  const adminPasswordHash = hashPassword(password);
  const totpSecret = generateTotpSecret("base32");
  const sessionSecret = randomBytes(64).toString("hex");
  const pgPassword = randomBytes(24).toString("hex");
  const redisPassword = randomBytes(24).toString("hex");

  console.log("\n=================================================================");
  console.log("AEGIS VAULT // PRODUCTION CREDENTIALS GENERATED");
  console.log("Copy the block below into your .env file (never commit .env!)");
  console.log("=================================================================\n");

  console.log(`POSTGRES_USER="aegis"`);
  console.log(`POSTGRES_PASSWORD="${pgPassword}"`);
  console.log(`POSTGRES_DB="aegis_vault"`);
  console.log(
    `DATABASE_URL="postgresql://aegis:${pgPassword}@vault-db:5432/aegis_vault?schema=public"`
  );
  console.log(`REDIS_PASSWORD="${redisPassword}"`);
  console.log(`REDIS_URL="redis://:${redisPassword}@vault-redis:6379"`);
  console.log("");
  console.log(`ADMIN_PASSWORD_HASH="${adminPasswordHash}"`);
  console.log(`SESSION_SECRET="${sessionSecret}"`);
  console.log(`TOTP_SECRET="${totpSecret}"`);
  console.log(`TOTP_STEP_SECONDS=60`);
  console.log(`TOTP_CODE_LENGTH=8`);
  console.log("");
  console.log(`DEMO_MODE=false`);
  console.log(`NEXT_PUBLIC_DEMO_MODE=false`);
  console.log("\n=================================================================");
  console.log("IMPORTANT: Store TOTP_SECRET offline for `npm run totp` CLI usage.");
}

void main();
