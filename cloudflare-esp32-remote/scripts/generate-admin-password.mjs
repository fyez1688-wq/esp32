import { pbkdf2Sync, randomBytes } from "node:crypto";
import { createInterface } from "node:readline/promises";

const readline = createInterface({ input: process.stdin, output: process.stdout });
const password = await readline.question("Cloud administrator password: ");
readline.close();

if (password.length < 10) {
  process.stderr.write("Password must contain at least 10 characters.\n");
  process.exit(1);
}

// Cloudflare Workers Web Crypto rejects PBKDF2 records above 100,000 iterations.
const iterations = 100_000;
const salt = randomBytes(16);
const hash = pbkdf2Sync(password, salt, iterations, 32, "sha256");
process.stdout.write(`pbkdf2-sha256$${iterations}$${salt.toString("base64url")}$${hash.toString("base64url")}\n`);
