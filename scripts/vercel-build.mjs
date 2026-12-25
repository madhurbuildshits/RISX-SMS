import { execSync } from "child_process";

function run(cmd, env = process.env) {
  execSync(cmd, { stdio: "inherit", env });
}

run("npx prisma generate");

if (process.env.VERCEL === "1") {
  const pgUrl = [
    process.env.POSTGRES_URL_NON_POOLING,
    process.env.DATABASE_URL,
    process.env.POSTGRES_PRISMA_URL,
    process.env.POSTGRES_URL,
  ].find(
    (v) =>
      typeof v === "string" &&
      (v.startsWith("postgresql://") || v.startsWith("postgres://"))
  );

  if (pgUrl) {
    const dbEnv = { ...process.env, DATABASE_URL: pgUrl };
    console.log("Applying idempotent security hardening SQL migration...");
    run(
      "npx prisma db execute --file prisma/migrations/security_hardening/migration.sql --schema prisma/schema.prisma",
      dbEnv
    );
    console.log("Applying FamApp auto-verification SQL migration...");
    run(
      "npx prisma db execute --file prisma/migrations/fampay_auto_verify/migration.sql --schema prisma/schema.prisma",
      dbEnv
    );
    console.log("Syncing Prisma schema against production PostgreSQL...");
    run("npx prisma db push --skip-generate", dbEnv);
  } else {
    console.warn("No PostgreSQL URL found in Vercel build env; skipping prisma db push.");
  }
}

run("npx next build");
