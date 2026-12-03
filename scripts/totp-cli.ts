import fs from "node:fs";
import path from "node:path";
import {
  DEFAULT_TOTP_LENGTH,
  DEFAULT_TOTP_STEP_SECONDS,
  generateTotpCode,
  generateTotpSecret,
  getTotpRemainingSeconds,
  type TotpFormat,
} from "../src/core/totp";

interface EnvMap {
  [key: string]: string;
}

function loadLocalEnv(envPath: string): EnvMap {
  if (!fs.existsSync(envPath)) {
    return {};
  }

  const raw = fs.readFileSync(envPath, "utf8");
  const parsed: EnvMap = {};

  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      continue;
    }

    const withoutExport = trimmed.startsWith("export ")
      ? trimmed.slice("export ".length).trim()
      : trimmed;

    const eqIndex = withoutExport.indexOf("=");
    if (eqIndex <= 0) {
      continue;
    }

    const key = withoutExport.slice(0, eqIndex).trim();
    let value = withoutExport.slice(eqIndex + 1).trim();

    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }

    parsed[key] = value;
  }

  return parsed;
}

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  if (!raw) {
    return fallback;
  }
  const num = Number.parseInt(raw, 10);
  return Number.isInteger(num) && num > 0 ? num : fallback;
}

function printSingleCode(
  secret: string,
  length: number,
  stepSeconds: number,
  format: TotpFormat
): void {
  const now = Date.now();
  const code = generateTotpCode(secret, {
    length,
    stepSeconds,
    format,
    timestampMs: now,
  });
  const remaining = getTotpRemainingSeconds(stepSeconds, now);

  console.log("AEGIS VAULT // OFFLINE TOTP GENERATOR");
  console.log("--------------------------------------");
  console.log(`ACTIVE CODE : ${code}`);
  console.log(`EXPIRES IN  : ${remaining}s / ${stepSeconds}s`);
  console.log(`ALGORITHM   : HMAC-SHA256 (${length} chars, ${format})`);
}

function main(): void {
  const args = process.argv.slice(2);

  if (args.includes("--generate") || args.includes("-g")) {
    const encoding = args.includes("--hex") ? "hex" : "base32";
    const secret = generateTotpSecret(encoding);
    console.log("AEGIS VAULT // NEW 32-BYTE TOTP SECRET");
    console.log("--------------------------------------");
    console.log(`TOTP_SECRET=${secret}`);
    console.log("\nStore this in your local .env file and keep it offline.");
    return;
  }

  const envPath = path.resolve(process.cwd(), ".env");
  const fileEnv = loadLocalEnv(envPath);

  const secret = fileEnv.TOTP_SECRET ?? process.env.TOTP_SECRET ?? "";
  if (!secret) {
    console.error("ERROR: TOTP_SECRET is not configured in .env or environment.");
    console.error("Hint : Run `npx tsx scripts/totp-cli.ts --generate` and add it to .env.");
    process.exit(1);
  }

  const stepSeconds = parsePositiveInt(
    fileEnv.TOTP_STEP_SECONDS ?? process.env.TOTP_STEP_SECONDS,
    DEFAULT_TOTP_STEP_SECONDS
  );
  const length = parsePositiveInt(
    fileEnv.TOTP_CODE_LENGTH ?? process.env.TOTP_CODE_LENGTH,
    DEFAULT_TOTP_LENGTH
  );
  const rawFormat = (fileEnv.TOTP_FORMAT ?? process.env.TOTP_FORMAT ?? "numeric").toLowerCase();
  const format: TotpFormat = rawFormat === "alphanumeric" ? "alphanumeric" : "numeric";

  if (args.includes("--watch") || args.includes("-w")) {
    const render = () => {
      const now = Date.now();
      const code = generateTotpCode(secret, {
        length,
        stepSeconds,
        format,
        timestampMs: now,
      });
      const remaining = getTotpRemainingSeconds(stepSeconds, now);
      process.stdout.write(
        `\r[AEGIS TOTP] CODE: ${code} | REMAINING: ${String(remaining).padStart(2, "0")}s / ${stepSeconds}s   `
      );
    };

    render();
    const timer = setInterval(render, 1000);
    process.on("SIGINT", () => {
      clearInterval(timer);
      process.stdout.write("\n");
      process.exit(0);
    });
    return;
  }

  printSingleCode(secret, length, stepSeconds, format);
}

main();
