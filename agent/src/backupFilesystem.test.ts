import assert from "node:assert/strict";
import crypto from "node:crypto";
import { existsSync } from "node:fs";
import {
  chmod,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  BackupFilesystemError,
  executeFilesystemBackup,
  formatResticBackupExit,
  parseBackupFilesystemPayload,
  resticSourceErrorCategory,
  sweepStaleStorageConfigs,
  vanishedSourceEntriesTolerated,
  writeTemporaryRcloneConfig,
} from "./backupFilesystem.js";
import { SealedSecretsError } from "./sealedSecrets.js";
import type { AgentConfig } from "./types.js";

/** The real agent runs on Linux; executable shebang fixtures are not portable on Windows. */
const linuxExecutionTest = process.platform === "win32" ? test.skip : test;

const validPayload = {
  version: 1,
  backupId: "backup-01",
  planId: "plan-01",
  sourcePath: "/srv/example-app",
  excludes: [],
  repository: {
    remoteName: "pluton",
    path: "managed-repositories/example",
    initialize: true,
  },
  rclone: {
    type: "sftp",
    options: {
      host: "sftp.example.internal",
      port: "22",
      user: "backup-user",
      pass: "this-is-a-test-only-password-value",
    },
  },
  repositoryPassword: "test-only-repository-password-value",
};
/** Leased-command context of the S3 design section 10.4 vector. */
const sealContext = {
  secret: "synthetic-agent-secret-0123456789abcdef",
  commandId: "cmd-synthetic-01",
  leaseToken: "0123456789abcdef0123456789abcdef0123456789abcdef",
};
const SEAL_LABEL = "pluton-agent-command-secrets-v1";

/** Independent test sealer (node:crypto only); the Agent itself only opens. */
function sealForTest(
  plaintext: unknown,
  context = sealContext,
  nonce = crypto.randomBytes(12),
) {
  const key = Buffer.from(
    crypto.hkdfSync(
      "sha256",
      Buffer.from(context.secret, "utf8"),
      Buffer.alloc(0),
      Buffer.from(SEAL_LABEL, "utf8"),
      32,
    ),
  );
  const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce, {
    authTagLength: 16,
  });
  cipher.setAAD(
    Buffer.from(
      `${SEAL_LABEL}\n${context.commandId}\n${context.leaseToken}`,
      "utf8",
    ),
  );
  const ciphertext = Buffer.concat([
    cipher.update(JSON.stringify(plaintext), "utf8"),
    cipher.final(),
  ]);
  return {
    alg: "A256GCM",
    kid: SEAL_LABEL,
    nonce: nonce.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
  };
}

/** S3 design section 10.4 sealed field, verbatim. */
const vectorSealed = {
  alg: "A256GCM",
  kid: "pluton-agent-command-secrets-v1",
  nonce: "AAECAwQFBgcICQoL",
  ciphertext:
    "jh0qetVE17GJz08s3DXhomumBqDIVOhzX3A4LgVFJeiH9JSKr4qR7OowvN0duifn639ReyzbjXGWiSEWAaymlLJKNnxwbrP+vLmuRdk9vI+wuUG8cJhENnxGV0LXHElNyPLQME0jaSjTfM7T0n9LTBr7V76enQuphACHq53aFDwiyFLa5p/2ML2748FcdivP43U+",
  tag: "pUKJ+stiEzlyVi8BFN6biQ==",
};

/** S3 design section 10.2 example with the 10.4 sealed field. */
const s3Version5Payload = {
  version: 5,
  backupId: "backup-01",
  planId: "plan-01",
  sourcePath: "/srv/example-app",
  excludes: [] as string[],
  repository: {
    remoteName: "pluton",
    path: "bucket-01/pluton/app-01",
    initialize: true,
  },
  rclone: {
    type: "s3",
    options: {
      provider: "Other",
      endpoint: "https://s3.example.internal",
      force_path_style: "true",
      use_accept_encoding_gzip: "false",
      no_check_bucket: "true",
    } as Record<string, string>,
  },
  sealed: vectorSealed,
};

function sftpVersion5Payload(
  sourcePath = "/srv/example-app",
  excludes: string[] = [],
) {
  return {
    version: 5,
    backupId: "backup-01",
    planId: "plan-01",
    sourcePath,
    excludes,
    repository: {
      remoteName: "pluton",
      path: "managed-repositories/example",
      initialize: true,
    },
    rclone: {
      type: "sftp",
      options: {
        host: "sftp.example.internal",
        port: "22",
        user: "backup-user",
      } as Record<string, string>,
    },
    sealed: sealForTest({
      repositoryPassword: validPayload.repositoryPassword,
      rclone: { pass: validPayload.rclone.options.pass },
    }),
  };
}

test("accepts the fixed BACKUP_FILESYSTEM envelope", () => {
  const parsed = parseBackupFilesystemPayload(validPayload);
  assert.equal(parsed.sourcePath, "/srv/example-app");
  assert.deepEqual(parsed.rclone.options, validPayload.rclone.options);
});

test("refuses external-SSH and generic-command SFTP options", () => {
  assert.throws(
    () =>
      parseBackupFilesystemPayload({
        ...validPayload,
        rclone: {
          ...validPayload.rclone,
          options: {
            ...validPayload.rclone.options,
            ssh: "ssh -o ProxyCommand=unsafe",
          },
        },
      }),
    /unsupported option/,
  );
});

test("refuses traversal, control characters, and unexpected command fields", () => {
  assert.throws(
    () =>
      parseBackupFilesystemPayload({
        ...validPayload,
        repository: { ...validPayload.repository, path: "managed/../other" },
      }),
    /traversal/,
  );
  assert.throws(
    () =>
      parseBackupFilesystemPayload({
        ...validPayload,
        sourcePath: "/srv/example\u0000app",
      }),
    /invalid/,
  );
  assert.throws(
    () =>
      parseBackupFilesystemPayload({
        ...validPayload,
        arbitraryShell: "never",
      }),
    /unsupported fields/,
  );
  assert.throws(
    () =>
      parseBackupFilesystemPayload({
        ...validPayload,
        parentLookupTimeoutMs: 0,
      }),
    /unsupported fields/,
  );
});

test("payload v5: opens the sealed S3 vector and merges the keys into the allowlisted options", () => {
  const parsed = parseBackupFilesystemPayload(s3Version5Payload, sealContext);
  assert.equal(parsed.version, 5);
  assert.equal(parsed.rclone.type, "s3");
  assert.deepEqual(parsed.rclone.options, {
    provider: "Other",
    endpoint: "https://s3.example.internal",
    force_path_style: "true",
    use_accept_encoding_gzip: "false",
    no_check_bucket: "true",
    access_key_id: "SYNTHETICKEY01",
    secret_access_key: "synthetic-secret-key-01",
  });
  assert.equal(parsed.repositoryPassword, "synthetic-repository-password-01");
  assert.equal(parsed.repository.path, "bucket-01/pluton/app-01");
});

test("payload v5: the SFTP password travels sealed and is merged before obscuring", () => {
  const parsed = parseBackupFilesystemPayload(
    sftpVersion5Payload(),
    sealContext,
  );
  assert.equal(parsed.rclone.type, "sftp");
  assert.deepEqual(parsed.rclone.options, {
    host: "sftp.example.internal",
    port: "22",
    user: "backup-user",
    pass: validPayload.rclone.options.pass,
  });
  assert.equal(parsed.repositoryPassword, validPayload.repositoryPassword);
});

test("payload v5: tampered, misbound or unkeyed sealed fields refuse the command", () => {
  for (const context of [
    { ...sealContext, commandId: "cmd-synthetic-02" },
    { ...sealContext, leaseToken: "f".repeat(48) },
    { ...sealContext, secret: "synthetic-other-agent-secret" },
  ])
    assert.throws(
      () => parseBackupFilesystemPayload(s3Version5Payload, context),
      SealedSecretsError,
    );
  const ciphertext = Buffer.from(vectorSealed.ciphertext, "base64");
  ciphertext[10] ^= 1;
  assert.throws(
    () =>
      parseBackupFilesystemPayload(
        {
          ...s3Version5Payload,
          sealed: {
            ...vectorSealed,
            ciphertext: ciphertext.toString("base64"),
          },
        },
        sealContext,
      ),
    SealedSecretsError,
  );
  assert.throws(
    () => parseBackupFilesystemPayload(s3Version5Payload),
    /leased command context/,
  );
  const { sealed: _sealed, ...unsealed } = s3Version5Payload;
  assert.throws(
    () => parseBackupFilesystemPayload(unsealed, sealContext),
    SealedSecretsError,
  );
});

test("payload v5: plaintext credentials and a top-level repository password are refused", () => {
  assert.throws(
    () =>
      parseBackupFilesystemPayload(
        {
          ...s3Version5Payload,
          repositoryPassword: "synthetic-repository-password-01",
        },
        sealContext,
      ),
    /must be sealed/,
  );
  for (const key of ["access_key_id", "secret_access_key", "pass"])
    assert.throws(
      () =>
        parseBackupFilesystemPayload(
          {
            ...s3Version5Payload,
            rclone: {
              type: "s3",
              options: {
                ...s3Version5Payload.rclone.options,
                [key]: "synthetic-plaintext",
              },
            },
          },
          sealContext,
        ),
      /must be sealed/,
    );
  assert.throws(
    () =>
      parseBackupFilesystemPayload(
        {
          ...sftpVersion5Payload(),
          rclone: {
            type: "sftp",
            options: {
              host: "sftp.example.internal",
              user: "backup-user",
              pass: "synthetic-plaintext",
            },
          },
        },
        sealContext,
      ),
    /must be sealed/,
  );
  assert.throws(
    () =>
      parseBackupFilesystemPayload(
        {
          ...s3Version5Payload,
          sealed: sealForTest({
            repositoryPassword: "synthetic-repository-password-01",
            rclone: { access_key_id: "SYNTHETICKEY01" },
          }),
        },
        sealContext,
      ),
    SealedSecretsError,
  );
  assert.throws(
    () =>
      parseBackupFilesystemPayload(
        {
          ...sftpVersion5Payload(),
          sealed: sealForTest({
            repositoryPassword: validPayload.repositoryPassword,
            rclone: {
              pass: validPayload.rclone.options.pass,
              access_key_id: "SYNTHETICKEY01",
            },
          }),
        },
        sealContext,
      ),
    SealedSecretsError,
  );
});

test("payload v5: S3 options are allowlisted and HTTPS-only with path style and no transfer compression", () => {
  const base = s3Version5Payload.rclone.options;
  const withOptions = (options: Record<string, string>) => ({
    ...s3Version5Payload,
    rclone: { type: "s3", options },
  });
  assert.equal(
    parseBackupFilesystemPayload(
      withOptions({
        ...base,
        region: "us-east-1",
        location_constraint: "us-east-1",
        acl: "private",
      }),
      sealContext,
    ).rclone.options.region,
    "us-east-1",
  );
  const cases: [Record<string, string>, RegExp][] = [
    [{ ...base, env_auth: "true" }, /unsupported option/],
    [
      { ...base, shared_credentials_file: "/root/.aws/credentials" },
      /unsupported option/,
    ],
    [{ ...base, endpoint: "http://s3.example.internal" }, /HTTPS origin/],
    [
      { ...base, endpoint: "https://s3.example.internal/bucket-01" },
      /HTTPS origin/,
    ],
    [
      { ...base, endpoint: "https://user:secret@s3.example.internal" },
      /HTTPS origin/,
    ],
    [{ ...base, endpoint: "https://s3.example.internal:443" }, /HTTPS origin/],
    [
      {
        provider: "Other",
        endpoint: base.endpoint,
        use_accept_encoding_gzip: "false",
      },
      /path-style/,
    ],
    [{ ...base, force_path_style: "false" }, /path-style/],
    [{ ...base, use_accept_encoding_gzip: "true" }, /transfer compression/],
    [
      { provider: "Other", endpoint: base.endpoint, force_path_style: "true" },
      /transfer compression/,
    ],
    [{ ...base, no_check_bucket: "yes" }, /bucket check/],
    [{ ...base, region: "us-east-1\nexec" }, /invalid/],
    [{ ...base, acl: "private;x" }, /invalid/],
  ];
  for (const [options, message] of cases)
    assert.throws(
      () => parseBackupFilesystemPayload(withOptions(options), sealContext),
      message,
      JSON.stringify(options),
    );
});

test("payload v5: S3 repositories must be a prefix inside a bucket", () => {
  for (const repositoryPath of [
    "bucket-01",
    "/bucket-01/app-01",
    "bucket-01//app-01",
    "bucket-01/./app-01",
    "bucket-01/app-01/",
    "bucket-01\\app-01",
    "bucket-01/../app-01",
  ])
    assert.throws(
      () =>
        parseBackupFilesystemPayload(
          {
            ...s3Version5Payload,
            repository: {
              ...s3Version5Payload.repository,
              path: repositoryPath,
            },
          },
          sealContext,
        ),
      /prefix inside a bucket|traversal/,
      repositoryPath,
    );
});

test("payload v5: versions 1 to 4 stay SFTP-only and newer versions are refused", () => {
  assert.throws(
    () =>
      parseBackupFilesystemPayload({
        ...validPayload,
        version: 4,
        rclone: { type: "s3", options: s3Version5Payload.rclone.options },
      }),
    /Only SFTP storage/,
  );
  assert.throws(
    () =>
      parseBackupFilesystemPayload(
        { ...s3Version5Payload, version: 6 },
        sealContext,
      ),
    /unsupported/,
  );
  assert.throws(
    () =>
      parseBackupFilesystemPayload(
        { ...s3Version5Payload, rclone: { type: "b2", options: {} } },
        sealContext,
      ),
    /Storage type is unsupported/,
  );
});

test("payload v5: accepts sourceDiagnosticsVersion as today and refuses any trust setting in the payload", () => {
  assert.equal(
    parseBackupFilesystemPayload(
      { ...s3Version5Payload, sourceDiagnosticsVersion: 1 },
      sealContext,
    ).sourceDiagnosticsVersion,
    1,
  );
  assert.equal(
    parseBackupFilesystemPayload(
      { ...sftpVersion5Payload(), sourceDiagnosticsVersion: 1 },
      sealContext,
    ).sourceDiagnosticsVersion,
    1,
  );
  assert.equal(
    parseBackupFilesystemPayload(s3Version5Payload, sealContext)
      .sourceDiagnosticsVersion,
    undefined,
  );
  assert.throws(
    () =>
      parseBackupFilesystemPayload(
        { ...s3Version5Payload, sourceDiagnosticsVersion: 2 },
        sealContext,
      ),
    /Source diagnostics version is unsupported/,
  );
  // Trust comes only from the Agent's own PLUTON_AGENT_STORAGE_CA_FILE (spec 6.1 point 2).
  for (const key of ["ca_cert", "no_check_certificate", "SSL_CERT_FILE"])
    assert.throws(
      () =>
        parseBackupFilesystemPayload(
          {
            ...s3Version5Payload,
            rclone: {
              type: "s3",
              options: {
                ...s3Version5Payload.rclone.options,
                [key]: "/etc/ssl/certs/synthetic.pem",
              },
            },
          },
          sealContext,
        ),
      /unsupported option/,
      key,
    );
  for (const field of ["trust", "storageCaFile", "caFile"])
    assert.throws(
      () =>
        parseBackupFilesystemPayload(
          { ...s3Version5Payload, [field]: "/etc/ssl/certs/synthetic.pem" },
          sealContext,
        ),
      /unsupported fields/,
      field,
    );
});

test("payload v5: keeps the version 4 exclusion grammar and the optional lifecycle", () => {
  assert.deepEqual(
    parseBackupFilesystemPayload(
      { ...s3Version5Payload, excludes: [" .cache/ ", "node_modules"] },
      sealContext,
    ).excludes,
    [".cache", "node_modules"],
  );
  assert.throws(() =>
    parseBackupFilesystemPayload(
      { ...s3Version5Payload, excludes: ["../escape"] },
      sealContext,
    ),
  );
  assert.equal(
    parseBackupFilesystemPayload(s3Version5Payload, sealContext).lifecycle,
    undefined,
  );
  assert.equal(
    parseBackupFilesystemPayload(
      {
        ...sftpVersion5Payload(),
        lifecycle: {
          version: 1,
          preHook: { id: "prepare", args: [], timeoutSeconds: 5 },
        },
      },
      sealContext,
    ).lifecycle?.version,
    1,
  );
});

/** A version 2 lifecycle database entry without its password (sealed in version 5). */
const databaseEntry = {
  databaseId: "db_one",
  engine: "mysql",
  host: "127.0.0.1",
  port: 3306,
  tls: "local",
  database: "example_db",
  username: "backup_reader",
  dumpFilename: "app.sql",
  timeoutSeconds: 60,
  maxDumpBytes: 4 * 1024 * 1024,
  includeRoutines: false,
  includeEvents: false,
};

function s3SealedWithDatabases(lifecycle: unknown) {
  return sealForTest({
    repositoryPassword: "synthetic-repository-password-01",
    rclone: {
      access_key_id: "SYNTHETICKEY01",
      secret_access_key: "synthetic-secret-key-01",
    },
    lifecycle,
  });
}

test("payload v5: database passwords are sealed per lifecycle shape and restored before use", () => {
  const twoDatabases = {
    version: 2,
    databases: [
      databaseEntry,
      {
        ...databaseEntry,
        databaseId: "db_two",
        database: "example_db2",
        dumpFilename: "two.sql",
      },
    ],
  };
  const parsed = parseBackupFilesystemPayload(
    {
      ...s3Version5Payload,
      lifecycle: twoDatabases,
      sealed: s3SealedWithDatabases({
        databases: {
          db_one: "synthetic-db-password-01",
          db_two: "synthetic-db\tpassword\n02",
        },
      }),
    },
    sealContext,
  );
  assert.equal(parsed.lifecycle?.version, 2);
  assert.deepEqual(
    parsed.lifecycle?.databases?.map((db) => [db.databaseId, db.password]),
    [
      ["db_one", "synthetic-db-password-01"],
      ["db_two", "synthetic-db\tpassword\n02"],
    ],
  );
  assert.ok(
    twoDatabases.databases.every((db) => !("password" in db)),
    "The signed payload object must not be modified.",
  );
  const { databaseId: _databaseId, ...singleDatabase } = databaseEntry;
  assert.equal(
    parseBackupFilesystemPayload(
      {
        ...sftpVersion5Payload(),
        lifecycle: { version: 1, database: singleDatabase },
        sealed: sealForTest({
          repositoryPassword: validPayload.repositoryPassword,
          rclone: { pass: validPayload.rclone.options.pass },
          lifecycle: { database: "synthetic-db-password-01" },
        }),
      },
      sealContext,
    ).lifecycle?.database?.password,
    "synthetic-db-password-01",
  );
  const refusals: [Record<string, unknown>, RegExp][] = [
    [
      {
        ...s3Version5Payload,
        lifecycle: {
          version: 2,
          databases: [{ ...databaseEntry, password: "synthetic-plaintext" }],
        },
        sealed: s3SealedWithDatabases({
          databases: { db_one: "synthetic-db-password-01" },
        }),
      },
      /database passwords must be sealed/,
    ],
    [
      {
        ...s3Version5Payload,
        lifecycle: twoDatabases,
        sealed: s3SealedWithDatabases({
          databases: { db_one: "synthetic-db-password-01" },
        }),
      },
      /no sealed password/,
    ],
    [{ ...s3Version5Payload, lifecycle: twoDatabases }, /no sealed password/],
    [
      {
        ...s3Version5Payload,
        lifecycle: twoDatabases,
        sealed: s3SealedWithDatabases({ database: "synthetic-db-password-01" }),
      },
      /no sealed password/,
    ],
    [
      {
        ...s3Version5Payload,
        lifecycle: twoDatabases,
        sealed: s3SealedWithDatabases({
          databases: {
            db_one: "synthetic-db-password-01",
            db_two: "synthetic-db-password-02",
            db_three: "synthetic-db-password-03",
          },
        }),
      },
      /no matching database/,
    ],
    [
      {
        ...s3Version5Payload,
        sealed: s3SealedWithDatabases({ database: "synthetic-db-password-01" }),
      },
      /no matching database/,
    ],
    [
      {
        ...s3Version5Payload,
        lifecycle: {
          version: 1,
          preHook: { id: "prepare", args: [], timeoutSeconds: 5 },
        },
        sealed: s3SealedWithDatabases({ database: "synthetic-db-password-01" }),
      },
      /no matching database/,
    ],
  ];
  for (const [candidate, message] of refusals)
    assert.throws(
      () => parseBackupFilesystemPayload(candidate, sealContext),
      message,
    );
  // Versions 1 to 4 keep the plain password unchanged.
  assert.equal(
    parseBackupFilesystemPayload({
      ...validPayload,
      version: 3,
      lifecycle: {
        version: 2,
        databases: [{ ...databaseEntry, password: "synthetic-db-password-01" }],
      },
    }).lifecycle?.databases?.[0].password,
    "synthetic-db-password-01",
  );
});

for (const mode of [
  "valid",
  "missing-receipt",
  "incompatible",
  "foreign-repository",
  "malformed",
  "process-failed",
  "output-limit",
  "timeout",
  "timeout-control-plane-outage",
  "timeout-parent-exit",
  "timeout-unavailable",
  "auth",
  "access",
  "transport",
  "invalid-config",
  "parent-auth",
  "parent-access",
  "parent-transport",
  "parent-corrupt",
  "parent-timeout-auth",
  "parent-timeout-corrupt",
  "cancelled",
]) {
  linuxExecutionTest(
    `parent discovery ${mode}: verified selection/fallback remains isolated and sanitized`,
    async () => {
      const fixture = await createExecutionFixture("");
      const stages: import("./backupFilesystem.js").BackupFilesystemStageEvent[] =
        [];
      const id = "a".repeat(64);
      try {
        await writeFile(
          path.join(fixture.binDir, "restic"),
          `#!/usr/bin/env node
import { appendFileSync, writeFileSync, existsSync } from 'node:fs';
import { spawn } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
const args = process.argv.slice(2), mode = ${JSON.stringify(mode)};
const state = path.dirname(path.dirname(process.env.RCLONE_CONFIG));
appendFileSync(path.join(state, 'restic-calls'), JSON.stringify(args)+'\\n');
if (args.includes('cat')) {
  if (mode === 'auth') { process.stderr.write('wrong password'); process.exit(12); }
  if (mode === 'access') { process.stderr.write('permission denied'); process.exit(1); }
  if (mode === 'transport') { process.stderr.write('connection refused'); process.exit(1); }
  if (mode === 'timeout-unavailable' && existsSync(path.join(state,'discovery'))) process.exit(10);
  console.log(JSON.stringify({ version: mode === 'invalid-config' ? 999 : 2, id: 'c'.repeat(64) }));
} else if (args.includes('--latest')) {
  writeFileSync(path.join(state,'discovery'), 'started');
  if (mode === 'parent-auth') { process.stderr.write('wrong password'); process.exit(12); }
  if (mode === 'parent-access') { process.stderr.write('permission denied'); process.exit(1); }
  if (mode === 'parent-transport') { process.stderr.write('connection refused'); process.exit(1); }
  if (mode === 'parent-corrupt') { process.stderr.write('ciphertext verification failed'); process.exit(1); }
  if (['timeout','timeout-control-plane-outage','timeout-parent-exit','timeout-unavailable','parent-timeout-auth','parent-timeout-corrupt','cancelled'].includes(mode)) {
    if (mode === 'parent-timeout-auth') process.stderr.write('wrong password');
    if (mode === 'parent-timeout-corrupt') process.stderr.write('ciphertext verification failed');
    const child=spawn(process.execPath,['-e','setInterval(()=>{},1000)'],{stdio:'inherit'});
    writeFileSync(path.join(state,'child-pid'),String(child.pid));
    if (mode === 'timeout-parent-exit') process.exit(0);
    setInterval(()=>{},1000);
  } else if (mode === 'malformed') console.log('not JSON');
  else if (mode === 'process-failed') { process.stderr.write(process.env.RESTIC_PASSWORD); process.exit(1); }
  else if (mode === 'output-limit') console.log('['+' '.repeat(2*1024*1024)+']');
  else console.log(JSON.stringify(mode === 'foreign-repository' ? [] : [{id:'a'.repeat(64),tree:'b'.repeat(64),hostname:os.hostname(),time:new Date(Date.now()-1000).toISOString(),tags:[mode==='incompatible'?'pluton-plan-plan-other':'pluton-plan-plan-01','pluton-backup-backup-old'],paths:[${JSON.stringify(fixture.source)}]}]));
} else if (args.includes('snapshots')) console.log('[]');
else if (args.includes('backup')) console.log(JSON.stringify({message_type:'summary',snapshot_id:'d'.repeat(64),files_new:0,files_changed:0,files_unmodified:0,dirs_new:0,dirs_changed:0,dirs_unmodified:0,data_blobs:0,tree_blobs:0,data_added:0,data_added_packed:0,total_files_processed:0,total_bytes_processed:0,total_duration:0}));
`,
        );
        let cancelled = false;
        let parentStarted = false;
        const input = {
          ...executionInput(fixture),
          successfulSnapshotIds: mode === "missing-receipt" ? [] : [id],
          parentLookupTimeoutMs: 300,
          shouldCancel: async () => {
            if (mode === "timeout-control-plane-outage" && parentStarted)
              throw new Error("Synthetic control-plane outage.");
            return cancelled;
          },
          onStage: (
            event: import("./backupFilesystem.js").BackupFilesystemStageEvent,
          ) => {
            stages.push(event);
            if (event.stage === "parent-discovery") parentStarted = true;
            if (mode === "cancelled" && event.stage === "parent-discovery")
              cancelled = true;
          },
        };
        const fatal = [
          "timeout-unavailable",
          "auth",
          "access",
          "transport",
          "invalid-config",
          "parent-auth",
          "parent-access",
          "parent-transport",
          "parent-corrupt",
          "parent-timeout-auth",
          "parent-timeout-corrupt",
          "cancelled",
        ].includes(mode);
        if (fatal) {
          await assert.rejects(
            executeFilesystemBackup(input),
            (error: unknown) => {
              assert(error instanceof BackupFilesystemError);
              assert.equal(error.stage, "repository-check");
              assert.equal(
                error.code,
                mode === "cancelled"
                  ? "cancelled"
                  : mode === "auth" || mode.endsWith("auth")
                    ? "target-check-auth-failed"
                    : mode === "access" || mode.endsWith("access")
                      ? "target-check-access-failed"
                      : mode === "transport" || mode.endsWith("transport")
                        ? "target-check-transport-failed"
                        : "repository-check-failed",
              );
              return true;
            },
          );
        } else await executeFilesystemBackup(input);
        const calls = await readCalls(
          path.join(fixture.dataDir, "restic-calls"),
        );
        const backup = calls.find((args) => args.includes("backup"));
        assert.equal(!!backup, !fatal);
        if (backup) {
          if (mode === "valid")
            assert.equal(backup[backup.indexOf("--parent") + 1], id);
          else {
            assert(!backup.includes("--parent"));
            assert.equal(
              backup[backup.indexOf("--group-by") + 1],
              "host,paths,tags",
            );
            assert(
              backup.includes("pluton-plan-plan-01") &&
                backup.includes("pluton-backup-backup-01"),
            );
          }
        }
        const lookup = calls.find((args) => args.includes("--latest"));
        if (lookup) {
          assert(!lookup.includes(id));
          assert(lookup.includes("pluton-plan-plan-01"));
          assert(lookup.includes("--no-lock"));
        }
        if (mode.startsWith("parent-") && mode !== "timeout-parent-exit") {
          assert(
            !stages.some(
              (event) =>
                event.message ===
                "parent lookup fallback; continuing without explicit parent",
            ),
          );
          assert(
            stages.some((event) => event.message === "real repository failure"),
          );
        }
        if (
          [
            "timeout",
            "timeout-control-plane-outage",
            "timeout-parent-exit",
            "malformed",
            "process-failed",
            "output-limit",
          ].includes(mode)
        ) {
          assert.equal(calls.filter((args) => args.includes("cat")).length, 2);
          assert(
            stages.some(
              (event) =>
                event.message ===
                "parent lookup fallback; continuing without explicit parent",
            ),
          );
        }
        if (mode.includes("timeout") || mode === "cancelled") {
          const pid = Number(
            await readFile(path.join(fixture.dataDir, "child-pid"), "utf8"),
          );
          for (let i = 0; i < 30; i++) {
            try {
              process.kill(pid, 0);
            } catch {
              break;
            }
            await new Promise((resolve) => setTimeout(resolve, 25));
          }
          assert.throws(() => process.kill(pid, 0), /ESRCH/);
        }
        assert(
          !JSON.stringify(stages).includes(validPayload.repositoryPassword),
        );
        assert(
          !JSON.stringify(stages).includes(validPayload.rclone.options.pass),
        );
        assert.deepEqual(
          (await readdir(fixture.dataDir)).filter((name) =>
            name.startsWith("rclone-"),
          ),
          [],
        );
      } finally {
        await rm(fixture.root, { recursive: true, force: true });
      }
    },
  );
}

const permissionTest = process.platform === "win32" ? test.skip : test;

permissionTest("creates a private temporary Rclone config", async () => {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), "pluton-agent-config-"));
  try {
    const temporary = await writeTemporaryRcloneConfig(dataDir, {
      host: "sftp.example.internal",
      pass: "obscured-test-password",
      user: "backup-user",
    });
    const directoryMode = (await stat(temporary.directory)).mode & 0o777;
    const fileMode = (await stat(temporary.configPath)).mode & 0o777;
    const contents = await readFile(temporary.configPath, "utf8");
    assert.equal(directoryMode, 0o700);
    assert.equal(fileMode, 0o600);
    assert.match(contents, /type = sftp/);
    assert.match(contents, /pass = obscured-test-password/);
    await rm(temporary.directory, { recursive: true, force: true });
    await assert.rejects(() => stat(temporary.directory));
  } finally {
    await rm(dataDir, { recursive: true, force: true });
  }
});

permissionTest(
  "sweeps stale temporary storage configs (SIGKILL, OOM, power loss) and nothing else",
  async () => {
    const dataDir = await mkdtemp(
      path.join(os.tmpdir(), "pluton-agent-sweep-"),
    );
    const outside = await mkdtemp(
      path.join(os.tmpdir(), "pluton-agent-sweep-outside-"),
    );
    try {
      const s3 = await writeTemporaryRcloneConfig(
        dataDir,
        {
          access_key_id: "SYNTHETICKEY01",
          endpoint: "https://s3.example.internal",
          secret_access_key: "synthetic-secret-key-01",
        },
        "s3",
      );
      const sftp = await writeTemporaryRcloneConfig(dataDir, {
        host: "sftp.example.internal",
        pass: "obscured-test-password",
        user: "backup-user",
      });
      await writeFile(path.join(outside, "keep.txt"), "synthetic\n");
      await symlink(outside, path.join(dataDir, "rclone-Link01"));
      await mkdir(path.join(dataDir, "jobs"));
      await mkdir(path.join(dataDir, "restic-cache"));
      await mkdir(path.join(dataDir, "rclone-not-a-temporary-dir"));
      await writeFile(path.join(dataDir, "rclone-abc123"), "regular file\n");
      await writeFile(path.join(dataDir, "identity.json"), "{}\n");
      assert.equal(await sweepStaleStorageConfigs(dataDir), 2);
      assert.ok(!existsSync(s3.directory));
      assert.ok(!existsSync(sftp.directory));
      assert.deepEqual((await readdir(dataDir)).sort(), [
        "identity.json",
        "jobs",
        "rclone-Link01",
        "rclone-abc123",
        "rclone-not-a-temporary-dir",
        "restic-cache",
      ]);
      assert.equal(
        await readFile(path.join(outside, "keep.txt"), "utf8"),
        "synthetic\n",
      );
      assert.equal(await sweepStaleStorageConfigs(dataDir), 0);
      assert.equal(
        await sweepStaleStorageConfigs(path.join(dataDir, "missing")),
        0,
      );
    } finally {
      await rm(dataDir, { recursive: true, force: true });
      await rm(outside, { recursive: true, force: true });
    }
  },
);

async function createExecutionFixture(
  listing: string,
  exitCode = 0,
  diagnostics = "",
): Promise<{
  root: string;
  source: string;
  dataDir: string;
  binDir: string;
}> {
  const root = await mkdtemp(path.join(os.tmpdir(), "pluton-agent-execution-"));
  const source = path.join(root, "source");
  const dataDir = path.join(root, "state");
  const binDir = path.join(root, "bin");
  await Promise.all([mkdir(source), mkdir(dataDir), mkdir(binDir)]);
  const rclone = `#!/usr/bin/env node
import { appendFileSync, readFileSync } from "node:fs";
import path from "node:path";
const args = process.argv.slice(2);
const config = process.env.RCLONE_CONFIG || "";
const state = config ? path.dirname(path.dirname(config)) : "";
const log = state ? path.join(state, "rclone.calls") : "";
if (log) appendFileSync(log, JSON.stringify(args) + "\\n");
if (args[0] === "obscure") {
  let input = "";
  process.stdin.on("data", chunk => input += chunk);
  process.stdin.on("end", () => process.stdout.write("obscured-test-value\\n"));
} else if (args[0] === "lsf") {
  const contents = readFileSync(config, "utf8");
  if (state) appendFileSync(path.join(state, "rclone.config-check"), contents.includes("obscured-test-value") ? "obscured\\n" : "plaintext\\n");
  process.stdout.write(${JSON.stringify(listing)});
  process.stderr.write(${JSON.stringify(diagnostics)});
  process.exitCode = ${exitCode};
}
`;
  const restic = `#!/usr/bin/env node
import { appendFileSync } from "node:fs";
import path from "node:path";
const args = process.argv.slice(2);
const config = process.env.RCLONE_CONFIG || "";
const state = config ? path.dirname(path.dirname(config)) : "";
const log = state ? path.join(state, "restic-calls") : "";
if (log) appendFileSync(log, JSON.stringify(args) + "\\n");
if (args.includes("cat") && args.includes("config")) { console.log(JSON.stringify({version:2,id:"c".repeat(64)})); process.exit(0); }
if (args.includes("snapshots")) process.exit(1);
if (args.includes("init")) process.exit(0);
if (args.includes("backup")) process.stdout.write(JSON.stringify({message_type:"summary",snapshot_id:"abcdef0123456789",files_new:0,files_changed:0,files_unmodified:0,dirs_new:0,dirs_changed:0,dirs_unmodified:0,data_blobs:0,tree_blobs:0,data_added:0,data_added_packed:0,total_files_processed:0,total_bytes_processed:0,total_duration:0}) + "\\n");
`;
  await writeFile(path.join(binDir, "rclone"), rclone);
  await writeFile(path.join(binDir, "restic"), restic);
  await Promise.all([
    chmod(path.join(binDir, "rclone"), 0o755),
    chmod(path.join(binDir, "restic"), 0o755),
  ]);
  return { root, source, dataDir, binDir };
}

function executionInput(
  fixture: Awaited<ReturnType<typeof createExecutionFixture>>,
) {
  return {
    payload: { ...validPayload, sourcePath: fixture.source },
    config: {
      serverUrl: new URL("https://example.invalid"),
      dataDir: fixture.dataDir,
      allowedRoots: [fixture.source],
      binDir: fixture.binDir,
      allowInsecureHttp: false,
    },
    allowedRoots: [fixture.source],
    shouldCancel: async () => false,
    onEvent: async () => undefined,
  };
}

async function readCalls(file: string): Promise<string[][]> {
  return (await readFile(file, "utf8"))
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line) as string[]);
}

for (const status of [0, 3])
  linuxExecutionTest(
    `structured Restic source errors remain failed with bounded diagnostics even with exit ${status}`,
    async () => {
      const fixture = await createExecutionFixture("");
      try {
        const record = JSON.stringify({
          message_type: "error",
          during: "archival",
          item: path.join(fixture.source, "app/logs/id_rsa"),
          error: {
            message:
              "open: permission denied; synthetic private provider detail",
          },
        });
        await writeFile(
          path.join(fixture.binDir, "restic"),
          `#!/usr/bin/env node
const args = process.argv.slice(2);
if (args.includes('cat')) console.log(JSON.stringify({version:2,id:'c'.repeat(64)}));
if (args.includes('backup')) {
  const line = ${JSON.stringify(record)};
  process.stderr.write(line.slice(0, 12));
  setTimeout(() => { process.stderr.write(line.slice(12)); process.exitCode = ${status}; }, 10);
}
`,
        );
        await assert.rejects(
          executeFilesystemBackup({
            ...executionInput(fixture),
            payload: {
              ...executionInput(fixture).payload,
              sourceDiagnosticsVersion: 1,
            },
          }),
          (error: unknown) => {
            assert.ok(error instanceof BackupFilesystemError);
            assert.equal(error.stage, "restic-backup");
            assert.equal(error.code, "source-entry-inaccessible");
            assert.deepEqual(error.sourceDiagnostics?.entries, [
              {
                relativePath: "app/logs/id_rsa",
                entryType: "unknown",
                errno: "EACCES",
                excluded: false,
              },
            ]);
            assert.ok(
              !JSON.stringify(error.sourceDiagnostics).includes(
                "synthetic private provider detail",
              ),
            );
            assert.ok(!error.message.includes("id_rsa"));
            return true;
          },
        );
      } finally {
        await rm(fixture.root, { recursive: true, force: true });
      }
    },
  );

linuxExecutionTest(
  "v4 workflow prunes excluded inaccessible entries, anchors actual argv and preserves mandatory private filters",
  async () => {
    const fixture = await createExecutionFixture("");
    const denied = path.join(fixture.source, "node_modules"),
      privateDirectory = path.join(fixture.source, ".ssh");
    await mkdir(denied);
    await mkdir(privateDirectory);
    await chmod(denied, 0);
    await chmod(privateDirectory, 0);
    try {
      const input = executionInput(fixture);
      const result = await executeFilesystemBackup({
        ...input,
        serverManagedSource: true,
        payload: {
          ...input.payload,
          version: 4,
          excludes: ["node_modules/", "*.sql"],
        },
      });
      assert(result.snapshotId);
      const calls = await readCalls(path.join(fixture.dataDir, "restic-calls"));
      const argv = calls.find((args) => args.includes("backup"))!;
      assert(argv.includes(`${fixture.source}/**/node_modules`));
      assert(argv.includes(`${fixture.source}/**/*.sql`));
      assert(argv.includes("**/.ssh"));
      assert(!argv.includes("*.sql"));
      await writeFile(
        path.join(fixture.source, "included"),
        "synthetic included",
      );
      await chmod(path.join(fixture.source, "included"), 0);
      await assert.rejects(
        executeFilesystemBackup({
          ...input,
          payload: {
            ...input.payload,
            version: 4,
            excludes: ["node_modules/", ".ssh/"],
          },
        }),
        (error: unknown) =>
          error instanceof BackupFilesystemError &&
          error.code === "source-entry-inaccessible",
      );
      await chmod(path.join(fixture.source, "included"), 0o600);
      await assert.rejects(
        executeFilesystemBackup({
          ...input,
          shouldCancel: async () => true,
          payload: {
            ...input.payload,
            version: 4,
            excludes: ["node_modules/", ".ssh/"],
          },
        }),
        (error: unknown) =>
          error instanceof BackupFilesystemError && error.code === "cancelled",
      );
      assert.equal(
        (await readCalls(path.join(fixture.dataDir, "restic-calls"))).filter(
          (args) => args.includes("backup"),
        ).length,
        1,
      );
    } finally {
      await chmod(denied, 0o700);
      await chmod(privateDirectory, 0o700);
      await rm(fixture.root, { recursive: true, force: true });
    }
  },
);

linuxExecutionTest(
  "reports a non-empty managed target before Restic init or backup",
  async () => {
    const fixture = await createExecutionFixture("repo\n");
    const stages: string[] = [];
    try {
      await assert.rejects(
        () =>
          executeFilesystemBackup({
            ...executionInput(fixture),
            onStage: (event) => stages.push(`${event.stage}:${event.message}`),
          }),
        (error) => {
          assert.ok(error instanceof BackupFilesystemError);
          assert.equal(error.stage, "repository-target-check");
          assert.equal(error.code, "repository-target-not-empty");
          return true;
        },
      );
      assert.ok(stages.includes("source-validation:source validated"));
      assert.ok(
        stages.includes(
          "temporary-storage-config:temporary storage config created",
        ),
      );
      assert.ok(stages.includes("repository-check:repository check started"));
      const resticCalls = await readCalls(
        path.join(fixture.dataDir, "restic-calls"),
      );
      const rcloneCalls = await readCalls(
        path.join(fixture.dataDir, "rclone.calls"),
      );
      assert.ok(rcloneCalls.some((args) => args[0] === "lsf"));
      assert.equal(
        await readFile(
          path.join(fixture.dataDir, "rclone.config-check"),
          "utf8",
        ),
        "obscured\n",
      );
      assert.ok(resticCalls.some((args) => args.includes("snapshots")));
      assert.ok(!resticCalls.some((args) => args.includes("init")));
      assert.ok(!resticCalls.some((args) => args.includes("backup")));
      assert.deepEqual(
        (await readdir(fixture.dataDir)).filter((name) =>
          name.startsWith("rclone-"),
        ),
        [],
      );
    } finally {
      await rm(fixture.root, { recursive: true, force: true });
    }
  },
);

linuxExecutionTest(
  "initializes an empty managed target and reaches Restic backup",
  async () => {
    const fixture = await createExecutionFixture("");
    const stages: string[] = [];
    try {
      const result = await executeFilesystemBackup({
        ...executionInput(fixture),
        onStage: (event) => stages.push(`${event.stage}:${event.message}`),
      });
      assert.equal(result.snapshotId, "abcdef0123456789");
      assert.ok(stages.includes("repository-target-check:target-empty"));
      assert.ok(
        stages.includes(
          "repository-initialization:repository initialization started",
        ),
      );
      assert.ok(stages.includes("restic-backup:restic backup started"));
      assert.ok(stages.includes("restic-backup:backup completed"));
      const resticCalls = await readCalls(
        path.join(fixture.dataDir, "restic-calls"),
      );
      assert.ok(resticCalls.some((args) => args.includes("init")));
      assert.ok(resticCalls.some((args) => args.includes("backup")));
      assert.deepEqual(
        (await readdir(fixture.dataDir)).filter((name) =>
          name.startsWith("rclone-"),
        ),
        [],
      );
    } finally {
      await rm(fixture.root, { recursive: true, force: true });
    }
  },
);

linuxExecutionTest(
  "initializes a missing managed target instead of treating exit code 3 as fatal",
  async () => {
    const fixture = await createExecutionFixture(
      "",
      3,
      "Failed to lsf: directory not found\n",
    );
    const stages: string[] = [];
    try {
      await executeFilesystemBackup({
        ...executionInput(fixture),
        onStage: (event) => stages.push(`${event.stage}:${event.message}`),
      });
      assert.ok(stages.includes("repository-target-check:target-not-found"));
      const resticCalls = await readCalls(
        path.join(fixture.dataDir, "restic-calls"),
      );
      const rcloneCalls = await readCalls(
        path.join(fixture.dataDir, "rclone.calls"),
      );
      assert.deepEqual(rcloneCalls, [
        ["lsf", "pluton:managed-repositories/example"],
      ]);
      assert.ok(
        resticCalls.some(
          (args) =>
            args.includes("init") &&
            args[1] === "rclone:pluton:managed-repositories/example",
        ),
      );
      assert.ok(resticCalls.some((args) => args.includes("backup")));
      assert.deepEqual(
        (await readdir(fixture.dataDir)).filter((name) =>
          name.startsWith("rclone-"),
        ),
        [],
      );
    } finally {
      await rm(fixture.root, { recursive: true, force: true });
    }
  },
);

for (const scenario of [
  {
    name: "authentication",
    diagnostics:
      "ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password], no supported methods remain",
    code: "target-check-auth-failed",
  },
  {
    name: "permission",
    diagnostics: "error listing target: permission denied",
    code: "target-check-access-failed",
  },
  {
    name: "transport",
    diagnostics: "dial tcp: connection refused",
    code: "target-check-transport-failed",
  },
  {
    name: "malformed configuration",
    diagnostics: "config section not found",
    code: "repository-target-check-failed",
  },
]) {
  linuxExecutionTest(
    `refuses init on ${scenario.name} failure and cleans up credentials`,
    async () => {
      const fixtureSecret = "synthetic-provider-secret-marker";
      const fixture = await createExecutionFixture(
        "",
        1,
        `${scenario.diagnostics}: ${fixtureSecret}\n`,
      );
      const stages: string[] = [];
      try {
        await assert.rejects(
          () =>
            executeFilesystemBackup({
              ...executionInput(fixture),
              onStage: (event) =>
                stages.push(`${event.stage}:${event.message}`),
            }),
          (error) => {
            assert.ok(error instanceof BackupFilesystemError);
            assert.equal(error.stage, "repository-target-check");
            assert.equal(error.code, scenario.code);
            assert.ok(!error.message.includes(fixtureSecret));
            assert.ok(!JSON.stringify(error).includes(fixtureSecret));
            return true;
          },
        );
        const calls = await readCalls(
          path.join(fixture.dataDir, "restic-calls"),
        );
        assert.ok(
          !calls.some(
            (args) => args.includes("init") || args.includes("backup"),
          ),
        );
        assert.ok(
          !stages.some(
            (stage) =>
              stage.includes("target-empty") ||
              stage.includes("target-not-found"),
          ),
        );
        assert.ok(!JSON.stringify(stages).includes(fixtureSecret));
        assert.deepEqual(
          (await readdir(fixture.dataDir)).filter((name) =>
            name.startsWith("rclone-"),
          ),
          [],
        );
      } finally {
        await rm(fixture.root, { recursive: true, force: true });
      }
    },
  );
}

linuxExecutionTest(
  "payload v5: follows version 3 source rules without exclusions and version 4 rules with them",
  async () => {
    const fixture = await createExecutionFixture("");
    const unreadable = path.join(fixture.source, "included.txt");
    await writeFile(unreadable, "synthetic included");
    await chmod(unreadable, 0);
    try {
      const base = executionInput(fixture);
      // Without exclusions the server would have sent version 1 to 3: no pre-backup scan.
      await executeFilesystemBackup({
        ...base,
        payload: sftpVersion5Payload(fixture.source),
        commandSeal: sealContext,
      });
      // With exclusions the server would have sent version 4: scan and anchored filters.
      await assert.rejects(
        executeFilesystemBackup({
          ...base,
          payload: sftpVersion5Payload(fixture.source, ["node_modules/"]),
          commandSeal: sealContext,
        }),
        (error: unknown) =>
          error instanceof BackupFilesystemError &&
          error.stage === "source-validation" &&
          error.code === "source-entry-inaccessible",
      );
      await chmod(unreadable, 0o600);
      await executeFilesystemBackup({
        ...base,
        payload: sftpVersion5Payload(fixture.source, ["*.sql"]),
        commandSeal: sealContext,
      });
      const backups = (
        await readCalls(path.join(fixture.dataDir, "restic-calls"))
      ).filter((args) => args.includes("backup"));
      assert.equal(backups.length, 2);
      assert.ok(!backups[0].some((arg) => arg.includes("**/")));
      assert.ok(backups[1].includes(`${fixture.source}/**/*.sql`));
    } finally {
      await chmod(unreadable, 0o600);
      await rm(fixture.root, { recursive: true, force: true });
    }
  },
);

/**
 * Fake Rclone/Restic for S3 version 5 runs. The first `lsf` is the S3 access
 * check (Task 7), any later `lsf` the empty-target check. Each call records its
 * arguments and SSL_CERT_FILE; the config is copied for inspection.
 */
async function createS3ExecutionFixture(
  options: {
    accessExit?: number;
    targetListing?: string;
    targetExit?: number;
    lsfDiagnostics?: string;
    backupExit?: number;
    backupDiagnostics?: string;
    /** After its stderr, `restic backup` hangs with no new output until killed by this signal. */
    backupSignal?: NodeJS.Signals;
  } = {},
) {
  const root = await mkdtemp(path.join(os.tmpdir(), "pluton-agent-s3-"));
  const source = path.join(root, "source");
  const dataDir = path.join(root, "state");
  const binDir = path.join(root, "bin");
  await Promise.all([mkdir(source), mkdir(dataDir), mkdir(binDir)]);
  await writeFile(path.join(source, "app.txt"), "synthetic source\n");
  await writeFile(
    path.join(binDir, "rclone"),
    `#!/usr/bin/env node
import { appendFileSync, copyFileSync, existsSync, writeFileSync } from "node:fs";
import path from "node:path";
const args = process.argv.slice(2);
const config = process.env.RCLONE_CONFIG || "";
if (!config) {
  process.exitCode = 97;
} else {
  const state = path.dirname(path.dirname(config));
  appendFileSync(path.join(state, "rclone.calls"), JSON.stringify(args) + "\\n");
  appendFileSync(path.join(state, "rclone.env"), JSON.stringify({ SSL_CERT_FILE: process.env.SSL_CERT_FILE ?? null }) + "\\n");
  if (args[0] === "lsf") {
    copyFileSync(config, path.join(state, "rclone.config-copy"));
    const access = !existsSync(path.join(state, "access-checked"));
    writeFileSync(path.join(state, "access-checked"), "1");
    process.stderr.write(${JSON.stringify(options.lsfDiagnostics ?? "")});
    if (access) process.exitCode = ${options.accessExit ?? 0};
    else {
      process.stdout.write(${JSON.stringify(options.targetListing ?? "")});
      process.exitCode = ${options.targetExit ?? 0};
    }
  }
}
`,
  );
  await writeFile(
    path.join(binDir, "restic"),
    `#!/usr/bin/env node
import { appendFileSync } from "node:fs";
import path from "node:path";
const args = process.argv.slice(2);
const state = path.dirname(path.dirname(process.env.RCLONE_CONFIG || ""));
appendFileSync(path.join(state, "restic-calls"), JSON.stringify(args) + "\\n");
appendFileSync(path.join(state, "restic.env"), JSON.stringify({ SSL_CERT_FILE: process.env.SSL_CERT_FILE ?? null, passwordOpened: process.env.RESTIC_PASSWORD === "synthetic-repository-password-01" }) + "\\n");
if (args.includes("cat") && args.includes("config")) console.log(JSON.stringify({ version: 2, id: "c".repeat(64) }));
else if (args.includes("snapshots")) process.exitCode = 10;
else if (args.includes("backup")) {
  process.stderr.write(${JSON.stringify((options.backupDiagnostics ?? "").replaceAll("@SOURCE@", source))});
  if (${JSON.stringify(options.backupSignal ?? "")}) setTimeout(() => process.kill(process.pid, ${JSON.stringify(options.backupSignal ?? "")}), 200);
  else if (${options.backupExit ?? 0} !== 0) process.exitCode = ${options.backupExit ?? 0};
  else process.stdout.write(JSON.stringify({ message_type: "summary", snapshot_id: "abcdef0123456789", files_new: 0, files_changed: 0, files_unmodified: 0, dirs_new: 0, dirs_changed: 0, dirs_unmodified: 0, data_blobs: 0, tree_blobs: 0, data_added: 0, data_added_packed: 0, total_files_processed: 0, total_bytes_processed: 0, total_duration: 0 }) + "\\n");
}
`,
  );
  await Promise.all([
    chmod(path.join(binDir, "rclone"), 0o755),
    chmod(path.join(binDir, "restic"), 0o755),
  ]);
  return { root, source, dataDir, binDir };
}

function s3ExecutionInput(
  fixture: Awaited<ReturnType<typeof createS3ExecutionFixture>>,
  payload: Record<string, unknown> = {
    ...s3Version5Payload,
    sourcePath: fixture.source,
  },
  config: Partial<AgentConfig> = {},
) {
  return {
    payload,
    commandSeal: sealContext,
    config: {
      serverUrl: new URL("https://example.invalid"),
      dataDir: fixture.dataDir,
      allowedRoots: [fixture.source],
      binDir: fixture.binDir,
      allowInsecureHttp: false,
      ...config,
    },
    allowedRoots: [fixture.source],
    shouldCancel: async () => false,
    onEvent: async () => undefined,
  };
}

async function readJsonLines<T>(file: string): Promise<T[]> {
  return (await readFile(file, "utf8"))
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line) as T);
}

linuxExecutionTest(
  "S3: writes a private type = s3 config with the plain sealed keys, never obscures, and backs up to the bucket prefix",
  async () => {
    const fixture = await createS3ExecutionFixture();
    const stages: string[] = [];
    try {
      const result = await executeFilesystemBackup({
        ...s3ExecutionInput(fixture),
        onStage: (event) => stages.push(`${event.stage}:${event.message}`),
      });
      assert.equal(result.snapshotId, "abcdef0123456789");
      const rcloneCalls = await readCalls(
        path.join(fixture.dataDir, "rclone.calls"),
      );
      assert.ok(!rcloneCalls.some((args) => args[0] === "obscure"));
      assert.ok(
        rcloneCalls.some(
          (args) =>
            args[0] === "lsf" && args[1] === "pluton:bucket-01/pluton/app-01",
        ),
      );
      assert.ok(
        !stages.some((stage) => stage.startsWith("sftp-password-obscure:")),
      );
      assert.ok(
        stages.includes(
          "temporary-storage-config:temporary storage config created",
        ),
      );
      const config = (
        await readFile(path.join(fixture.dataDir, "rclone.config-copy"), "utf8")
      ).split("\n");
      assert.deepEqual(config.slice(0, 3), [
        "[pluton]",
        "type = s3",
        "env_auth = false",
      ]);
      for (const line of [
        "access_key_id = SYNTHETICKEY01",
        "secret_access_key = synthetic-secret-key-01",
        "endpoint = https://s3.example.internal",
        "provider = Other",
        "force_path_style = true",
        "use_accept_encoding_gzip = false",
        "no_check_bucket = true",
      ])
        assert.ok(config.includes(line), line);
      const resticCalls = await readCalls(
        path.join(fixture.dataDir, "restic-calls"),
      );
      for (const command of ["init", "backup"])
        assert.ok(
          resticCalls.some(
            (args) =>
              args.includes(command) &&
              args[1] === "rclone:pluton:bucket-01/pluton/app-01",
          ),
          command,
        );
      assert.ok(
        (
          await readJsonLines<{ passwordOpened: boolean }>(
            path.join(fixture.dataDir, "restic.env"),
          )
        ).every((entry) => entry.passwordOpened),
      );
      assert.ok(!JSON.stringify(stages).includes("synthetic-secret-key-01"));
      assert.deepEqual(
        (await readdir(fixture.dataDir)).filter((name) =>
          name.startsWith("rclone-"),
        ),
        [],
      );
    } finally {
      await rm(fixture.root, { recursive: true, force: true });
    }
  },
);

permissionTest(
  "S3: the temporary Rclone config is private and pins env_auth off",
  async () => {
    const dataDir = await mkdtemp(
      path.join(os.tmpdir(), "pluton-agent-s3-config-"),
    );
    try {
      const temporary = await writeTemporaryRcloneConfig(
        dataDir,
        {
          endpoint: "https://s3.example.internal",
          access_key_id: "SYNTHETICKEY01",
          secret_access_key: "synthetic-secret-key-01",
          force_path_style: "true",
          use_accept_encoding_gzip: "false",
        },
        "s3",
      );
      assert.equal((await stat(temporary.directory)).mode & 0o777, 0o700);
      assert.equal((await stat(temporary.configPath)).mode & 0o777, 0o600);
      assert.equal(
        await readFile(temporary.configPath, "utf8"),
        "[pluton]\ntype = s3\nenv_auth = false\naccess_key_id = SYNTHETICKEY01\nendpoint = https://s3.example.internal\nforce_path_style = true\nsecret_access_key = synthetic-secret-key-01\nuse_accept_encoding_gzip = false\n",
      );
      await assert.rejects(
        writeTemporaryRcloneConfig(
          dataDir,
          { endpoint: "https://s3.example.internal\n[other]" },
          "s3",
        ),
        (error: unknown) =>
          error instanceof Error &&
          error.message === "Storage configuration contains an unsafe value.",
      );
    } finally {
      await rm(dataDir, { recursive: true, force: true });
    }
  },
);

/** Root-owned, readable PEM bundle present in the Ubuntu validation image (ca-certificates). */
const rootOwnedCaBundle = "/etc/ssl/certs/ca-certificates.crt";

linuxExecutionTest(
  "S3: PLUTON_AGENT_STORAGE_CA_FILE reaches Restic and Rclone as SSL_CERT_FILE",
  async () => {
    assert.ok(
      existsSync(rootOwnedCaBundle),
      "The Ubuntu validation image provides a root-owned CA bundle.",
    );
    for (const storageCaFile of [rootOwnedCaBundle, undefined]) {
      const fixture = await createS3ExecutionFixture();
      try {
        await executeFilesystemBackup(
          s3ExecutionInput(
            fixture,
            undefined,
            storageCaFile ? { storageCaFile } : {},
          ),
        );
        for (const file of ["rclone.env", "restic.env"])
          assert.ok(
            (
              await readJsonLines<{ SSL_CERT_FILE: string | null }>(
                path.join(fixture.dataDir, file),
              )
            ).every((entry) => entry.SSL_CERT_FILE === (storageCaFile ?? null)),
            `${file} ${storageCaFile ?? "without CA"}`,
          );
      } finally {
        await rm(fixture.root, { recursive: true, force: true });
      }
    }
  },
);

linuxExecutionTest(
  "S3: a storage CA that is not root-owned refuses the backup before any storage tool runs",
  async () => {
    const fixture = await createS3ExecutionFixture();
    const unowned = path.join(fixture.root, "storage-ca.pem");
    await writeFile(unowned, "synthetic CA\n", { mode: 0o644 });
    try {
      await assert.rejects(
        executeFilesystemBackup(
          s3ExecutionInput(fixture, undefined, { storageCaFile: unowned }),
        ),
        (error: unknown) => {
          assert.ok(error instanceof BackupFilesystemError);
          assert.equal(error.stage, "temporary-storage-config");
          assert.equal(error.code, "temporary-config-failed");
          return true;
        },
      );
      assert.ok(!existsSync(path.join(fixture.dataDir, "rclone.calls")));
      assert.ok(!existsSync(path.join(fixture.dataDir, "restic-calls")));
      assert.deepEqual(
        (await readdir(fixture.dataDir)).filter((name) =>
          name.startsWith("rclone-"),
        ),
        [],
      );
    } finally {
      await rm(fixture.root, { recursive: true, force: true });
    }
  },
);

linuxExecutionTest(
  "S3: an SFTP backup ignores the storage CA setting",
  async () => {
    const fixture = await createExecutionFixture("");
    try {
      const input = executionInput(fixture);
      const result = await executeFilesystemBackup({
        ...input,
        config: {
          ...input.config,
          storageCaFile: path.join(fixture.root, "absent-storage-ca.pem"),
        },
      });
      assert.equal(result.snapshotId, "abcdef0123456789");
    } finally {
      await rm(fixture.root, { recursive: true, force: true });
    }
  },
);

for (const scenario of [
  {
    name: "an unknown access key",
    diagnostics:
      "operation error S3: ListObjectsV2, https response error StatusCode: 403, RequestID: 1, HostID: 2, api error InvalidAccessKeyId: The access key ID you provided does not exist in our records.",
    code: "target-check-auth-failed",
  },
  {
    name: "a wrong secret key",
    diagnostics:
      "operation error S3: ListObjectsV2, https response error StatusCode: 403, RequestID: 1, HostID: 2, api error SignatureDoesNotMatch: The request signature we calculated does not match the signature you provided.",
    code: "target-check-auth-failed",
  },
  {
    name: "a refused bucket",
    diagnostics:
      "operation error S3: ListObjectsV2, https response error StatusCode: 403, RequestID: 1, HostID: 2, api error AccessDenied: Access Denied",
    code: "target-check-access-failed",
  },
  {
    name: "an untrusted certificate",
    diagnostics:
      'Get "https://s3.example.internal/bucket-01?delimiter=%2F": tls: failed to verify certificate: x509: certificate signed by unknown authority',
    code: "target-check-transport-failed",
  },
  {
    name: "a DNS server failure",
    diagnostics:
      "lookup s3.example.internal on 192.0.2.53:53: server misbehaving",
    code: "target-check-transport-failed",
  },
  {
    name: "a throttled endpoint",
    diagnostics:
      "operation error S3: ListObjectsV2, https response error StatusCode: 503, RequestID: 1, HostID: 2, api error SlowDown: Please reduce your request rate.",
    code: "target-check-transport-failed",
  },
  {
    name: "an unrecognised provider failure",
    diagnostics: "synthetic unrecognised provider failure",
    code: "repository-check-failed",
  },
])
  linuxExecutionTest(
    `S3: the access check maps ${scenario.name} to ${scenario.code} before Restic runs`,
    async () => {
      const providerSecret = "synthetic-provider-secret-marker";
      const fixture = await createS3ExecutionFixture({
        accessExit: 1,
        lsfDiagnostics: `${scenario.diagnostics} ${providerSecret}\n`,
      });
      const stages: import("./backupFilesystem.js").BackupFilesystemStageEvent[] =
        [];
      try {
        await assert.rejects(
          executeFilesystemBackup({
            ...s3ExecutionInput(fixture),
            onStage: (event) => stages.push(event),
          }),
          (error: unknown) => {
            assert.ok(error instanceof BackupFilesystemError);
            assert.equal(error.stage, "repository-check");
            assert.equal(error.code, scenario.code);
            assert.ok(!JSON.stringify(error).includes(providerSecret));
            return true;
          },
        );
        assert.equal(
          (await readCalls(path.join(fixture.dataDir, "rclone.calls"))).filter(
            (args) => args[0] === "lsf",
          ).length,
          1,
          "One access check, no retry loop",
        );
        assert.ok(
          !existsSync(path.join(fixture.dataDir, "restic-calls")),
          "Restic must not run after a failed S3 access check.",
        );
        assert.ok(
          stages.some((event) => event.message === "real repository failure"),
        );
        for (const forbidden of [providerSecret, "synthetic-secret-key-01"])
          assert.ok(!JSON.stringify(stages).includes(forbidden));
        assert.deepEqual(
          (await readdir(fixture.dataDir)).filter((name) =>
            name.startsWith("rclone-"),
          ),
          [],
        );
      } finally {
        await rm(fixture.root, { recursive: true, force: true });
      }
    },
  );

linuxExecutionTest(
  "S3: a missing bucket (rclone exit 3) is a repository failure, never an empty target",
  async () => {
    const fixture = await createS3ExecutionFixture({
      accessExit: 3,
      lsfDiagnostics: "directory not found\n",
    });
    try {
      await assert.rejects(
        executeFilesystemBackup(s3ExecutionInput(fixture)),
        (error: unknown) =>
          error instanceof BackupFilesystemError &&
          error.stage === "repository-check" &&
          error.code === "repository-check-failed",
      );
      assert.ok(!existsSync(path.join(fixture.dataDir, "restic-calls")));
    } finally {
      await rm(fixture.root, { recursive: true, force: true });
    }
  },
);

linuxExecutionTest(
  "S3: objects under the prefix refuse initialization; an empty listing initializes",
  async () => {
    const occupied = await createS3ExecutionFixture({
      targetListing: "config\n",
    });
    try {
      await assert.rejects(
        executeFilesystemBackup(s3ExecutionInput(occupied)),
        (error: unknown) =>
          error instanceof BackupFilesystemError &&
          error.stage === "repository-target-check" &&
          error.code === "repository-target-not-empty",
      );
      assert.ok(
        !(await readCalls(path.join(occupied.dataDir, "restic-calls"))).some(
          (args) => args.includes("init") || args.includes("backup"),
        ),
      );
    } finally {
      await rm(occupied.root, { recursive: true, force: true });
    }
    const missingBucket = await createS3ExecutionFixture({ targetExit: 3 });
    try {
      await assert.rejects(
        executeFilesystemBackup(s3ExecutionInput(missingBucket)),
        (error: unknown) =>
          error instanceof BackupFilesystemError &&
          error.stage === "repository-target-check" &&
          error.code === "repository-target-check-failed",
      );
      assert.ok(
        !(
          await readCalls(path.join(missingBucket.dataDir, "restic-calls"))
        ).some((args) => args.includes("init")),
      );
    } finally {
      await rm(missingBucket.root, { recursive: true, force: true });
    }
    const empty = await createS3ExecutionFixture();
    const stages: string[] = [];
    try {
      await executeFilesystemBackup({
        ...s3ExecutionInput(empty),
        onStage: (event) => stages.push(`${event.stage}:${event.message}`),
      });
      assert.ok(
        stages.includes("repository-check:storage access check started"),
      );
      assert.ok(stages.includes("repository-check:storage access verified"));
      assert.ok(stages.includes("repository-target-check:target-empty"));
      assert.ok(!stages.includes("repository-target-check:target-not-found"));
      assert.equal(
        (await readCalls(path.join(empty.dataDir, "rclone.calls"))).filter(
          (args) => args[0] === "lsf",
        ).length,
        2,
      );
    } finally {
      await rm(empty.root, { recursive: true, force: true });
    }
  },
);

/**
 * The captured decisive end of a real storage failure (docs/S3_REPOSITORY.md):
 * Restic's give-up line and its final backend error. Storage lines decide the
 * category only when the run ended this way; the same lines alone (a retry
 * Restic recovered from) never make a storage failure.
 */
const RESTIC_STORAGE_GAVE_UP =
  [
    "Save(<data/0123456789>) failed: unexpected HTTP response (500): 500 Internal Server Error",
    '{"message_type":"exit_error","code":1,"message":"Fatal: unable to save snapshot: unexpected HTTP response (500): 500 Internal Server Error"}',
  ].join("\n") + "\n";

for (const scenario of [
  {
    name: "a refused upload",
    diagnostics:
      "rclone: operation error S3: PutObject, https response error StatusCode: 403, RequestID: 1, HostID: 2, api error AccessDenied: Access Denied\nFatal: unable to save snapshot: synthetic\n",
    code: "target-check-access-failed",
  },
  {
    name: "a rejected key",
    diagnostics:
      "rclone: operation error S3: PutObject, https response error StatusCode: 403, RequestID: 1, HostID: 2, api error SignatureDoesNotMatch: The request signature we calculated does not match the signature you provided.\n",
    code: "target-check-auth-failed",
  },
  {
    name: "a provider error",
    diagnostics:
      "rclone: operation error S3: PutObject, https response error StatusCode: 500, RequestID: 1, HostID: 2, api error InternalError: We encountered an internal error.\n",
    code: "target-check-transport-failed",
  },
  {
    name: "an unclassified failure",
    diagnostics: "Fatal: unable to save snapshot: synthetic\n",
    code: "restic-backup-failed",
  },
])
  linuxExecutionTest(
    `S3: a Restic backup failure from ${scenario.name} becomes ${scenario.code} once Restic gave up, restic-backup-failed before`,
    async () => {
      for (const [diagnostics, code] of [
        [scenario.diagnostics + RESTIC_STORAGE_GAVE_UP, scenario.code],
        [scenario.diagnostics, "restic-backup-failed"],
      ]) {
        const fixture = await createS3ExecutionFixture({
          backupExit: 1,
          backupDiagnostics: diagnostics,
        });
        try {
          await assert.rejects(
            executeFilesystemBackup(s3ExecutionInput(fixture)),
            (error: unknown) => {
              assert.ok(error instanceof BackupFilesystemError);
              assert.equal(error.stage, "restic-backup");
              assert.equal(error.code, code);
              assert.ok(!JSON.stringify(error).includes("RequestID"));
              return true;
            },
          );
        } finally {
          await rm(fixture.root, { recursive: true, force: true });
        }
      }
    },
  );

const SYNTHETIC_SOURCE_READ_ERRORS = [
  "error: /srv/example-app/a.txt: read /srv/example-app/a.txt: i/o timeout",
  "error: /srv/example-app/b.txt: open /srv/example-app/b.txt: connection timed out",
  "error: /srv/example-app/c.txt: read /srv/example-app/c.txt: broken pipe",
  "error: /srv/example-app/d.txt: unexpected EOF",
  "error: /srv/example-app/AccessDenied-status code: 403.txt: lstat /srv/example-app/AccessDenied-status code: 403.txt: input/output error",
  "open /srv/example-app/e.txt: connection reset by peer",
  "Lstat /srv/example-app/f.txt: no route to host",
  "cannot read /srv/example-app/g.txt: i/o timeout",
].join("\n");

for (const scenario of [
  {
    name: "only source read errors",
    diagnostics: `${SYNTHETIC_SOURCE_READ_ERRORS}\nWarning: at least one source file could not be read\n`,
    code: "restic-backup-failed",
  },
  {
    name: "a source file named like an access error",
    diagnostics:
      "error: /srv/example-app/AccessDenied-status code: 403.txt: read /srv/example-app/AccessDenied-status code: 403.txt: EOF\n",
    code: "restic-backup-failed",
  },
  {
    name: "a relative artifact path with storage-looking text",
    diagnostics:
      "error: dump/s3.backup.sql: read dump/s3.backup.sql: i/o timeout\nerror: dump/HTTP-api error.sql: read dump/HTTP-api error.sql: connection timed out\nerror: dump/api error AccessDenied.sql: EOF\n",
    code: "restic-backup-failed",
  },
  {
    name: "an rclone line that also says cannot read",
    diagnostics: "rclone: Failed to copy: cannot read response: i/o timeout\n",
    code: "target-check-transport-failed",
  },
  {
    name: "broad markers without backend context",
    diagnostics: "warning: s3.example.internal HTTP api error i/o timeout\n",
    code: "restic-backup-failed",
  },
  {
    name: "a Rclone transport line",
    diagnostics:
      'rclone: Failed to copy: Put "https://s3.example.internal/bucket-01/data": read tcp 192.0.2.10:1->192.0.2.11:443: i/o timeout\n',
    code: "target-check-transport-failed",
  },
  {
    name: "a Restic backend Save line",
    diagnostics:
      "Save(<data/0123456789>) returned error, retrying after 1s: i/o timeout\n",
    code: "target-check-transport-failed",
  },
  {
    name: "a backend signature line",
    diagnostics:
      "Load(<data/0123456789>, 0, 0) returned error: api error SignatureDoesNotMatch: The request signature we calculated does not match.\n",
    code: "target-check-auth-failed",
  },
  {
    name: "a backend AccessDenied line",
    diagnostics:
      "Fatal: unable to open repository: api error AccessDenied: Access Denied\n",
    code: "target-check-access-failed",
  },
  {
    name: "source errors mixed with one backend transport line",
    diagnostics: `${SYNTHETIC_SOURCE_READ_ERRORS}\nrclone: Failed to copy: connection timed out\n`,
    code: "target-check-transport-failed",
  },
  {
    name: "a source file named like an auth error next to a backend timeout",
    diagnostics:
      "error: /srv/example-app/SignatureDoesNotMatch.txt: read /srv/example-app/SignatureDoesNotMatch.txt: EOF\nSave(<data/0123456789>) returned error: i/o timeout\n",
    code: "target-check-transport-failed",
  },
])
  linuxExecutionTest(
    `S3: backup stderr with ${scenario.name} reports ${scenario.code} once Restic gave up, restic-backup-failed before`,
    async () => {
      for (const [diagnostics, code] of [
        [scenario.diagnostics + RESTIC_STORAGE_GAVE_UP, scenario.code],
        [scenario.diagnostics, "restic-backup-failed"],
      ]) {
        const fixture = await createS3ExecutionFixture({
          backupExit: 1,
          backupDiagnostics: diagnostics,
        });
        const stages: string[] = [];
        try {
          await assert.rejects(
            executeFilesystemBackup({
              ...s3ExecutionInput(fixture),
              onStage: (event) =>
                stages.push(`${event.stage}:${event.message}`),
            }),
            (error: unknown) => {
              assert.ok(error instanceof BackupFilesystemError);
              assert.equal(error.stage, "restic-backup");
              assert.equal(error.code, code);
              const text = JSON.stringify([error, stages]);
              for (const leaked of [
                "/srv/example-app",
                "example.internal",
                "192.0.2.",
                "bucket-01",
                "0123456789",
                "AccessDenied-status",
              ])
                assert.ok(!text.includes(leaked), leaked);
              return true;
            },
          );
        } finally {
          await rm(fixture.root, { recursive: true, force: true });
        }
      }
    },
  );

/**
 * Real `restic backup --json` stderr shapes (Restic 0.19.1 through its Rclone
 * backend, Rclone 1.75.1 `serve s3` over HTTPS), captured in the Ubuntu
 * validation image (docs/S3_REPOSITORY.md). Paths, object names, hosts and
 * buckets are replaced by synthetic values; `@SOURCE@` is the fixture source.
 * The ESTALE line reuses the captured EIO shape with Go's ESTALE text.
 */
const CAPTURED = {
  sourcePermissionDenied: [
    '{"message_type":"error","error":{"message":"openfile for readdirnames failed: open @SOURCE@/app/locked-dir: permission denied"},"during":"scan","item":"@SOURCE@/app/locked-dir"}',
    '{"message_type":"error","error":{"message":"open @SOURCE@/app/unreadable.txt: permission denied"},"during":"archival","item":"@SOURCE@/app/unreadable.txt"}',
  ],
  sourceReadFailures: [
    '{"message_type":"error","error":{"message":"failed to save @SOURCE@/nfs/report.dat: read @SOURCE@/nfs/report.dat: input/output error"},"during":"archival","item":"@SOURCE@/nfs/report.dat"}',
    '{"message_type":"error","error":{"message":"failed to save @SOURCE@/nfs/ledger.dat: read @SOURCE@/nfs/ledger.dat: stale NFS file handle"},"during":"archival","item":"@SOURCE@/nfs/ledger.dat"}',
  ],
  partialExit:
    '{"message_type":"exit_error","code":3,"message":"Warning: at least one source file could not be read"}',
  uploadRetried503: [
    "rclone: 2026/11/15 17:03:07 ERROR : data/01/0123456789abcdef: Post request put error: operation error S3: PutObject, exceeded maximum number of attempts, 1, https response error StatusCode: 503, RequestID: 1, HostID: , api error ServiceUnavailable: Service Unavailable",
    "rclone: 2026/11/15 17:03:07 ERROR : data/01/0123456789abcdef: Post request rcat error: operation error S3: PutObject, exceeded maximum number of attempts, 1, https response error StatusCode: 503, RequestID: 1, HostID: , api error ServiceUnavailable: Service Unavailable",
    "Save(<data/0123456789>) returned error, retrying after 1.207734412s: unexpected HTTP response (500): 500 Internal Server Error",
  ],
  uploadRetried403: [
    "rclone: 2026/11/15 17:03:06 ERROR : data/01/0123456789abcdef: Post request put error: operation error S3: PutObject, https response error StatusCode: 403, RequestID: 1, HostID: , api error AccessDenied: Access Denied",
    "rclone: 2026/11/15 17:03:06 ERROR : data/01/0123456789abcdef: Post request rcat error: operation error S3: PutObject, https response error StatusCode: 403, RequestID: 1, HostID: , api error AccessDenied: Access Denied",
    "Save(<data/0123456789>) returned error, retrying after 904.774335ms: unexpected HTTP response (500): 500 Internal Server Error",
  ],
  uploadRefused: [
    'rclone: 2026/11/15 17:16:34 ERROR : data/01/0123456789abcdef: Post request put error: operation error S3: PutObject, exceeded maximum number of attempts, 1, https response error StatusCode: 0, RequestID: , HostID: , request send failed, Put "https://s3.example.internal/bucket-01/managed/app-01/data/01/0123456789abcdef?x-id=PutObject": dial tcp 192.0.2.10:443: connect: connection refused',
    'rclone: 2026/11/15 17:16:34 ERROR : data/01/0123456789abcdef: Post request rcat error: operation error S3: PutObject, exceeded maximum number of attempts, 1, https response error StatusCode: 0, RequestID: , HostID: , request send failed, Put "https://s3.example.internal/bucket-01/managed/app-01/data/01/0123456789abcdef?x-id=PutObject": dial tcp 192.0.2.10:443: connect: connection refused',
    "Save(<data/0123456789>) returned error, retrying after 51.37068246s: unexpected HTTP response (500): 500 Internal Server Error",
  ],
  uploadGaveUp:
    "Save(<data/0123456789>) failed: unexpected HTTP response (500): 500 Internal Server Error",
  // After the pack upload gave up: lock refresh, unlock retries, then the final error.
  unlockRefused: [
    "Save(<lock/0123456789>) failed: unexpected HTTP response (500): 500 Internal Server Error",
    "unable to refresh lock: unexpected HTTP response (500): 500 Internal Server Error",
    "Remove(<lock/0123456789>) returned error, retrying after 1.361621548s: unexpected HTTP response (500): 500 Internal Server Error",
    'rclone: 2026/11/15 17:23:05 ERROR : locks/0123456789abcdef: Delete request remove error: operation error S3: DeleteObject, https response error StatusCode: 0, RequestID: , HostID: , request send failed, Delete "https://s3.example.internal/bucket-01/managed/app-01/locks/0123456789abcdef?x-id=DeleteObject": dial tcp 192.0.2.10:443: connect: connection refused',
    "rclone: failed to get rate limit token, retry quota exceeded, 0 available, 5 requested",
    "Remove(<lock/0123456789>) returned error, retrying after 1m27.374364306s: unexpected HTTP response (500): 500 Internal Server Error",
    "error while unlocking: context canceled",
  ],
  unlockDenied: [
    "Save(<lock/0123456789>) failed: unexpected HTTP response (500): 500 Internal Server Error",
    "unable to refresh lock: unexpected HTTP response (500): 500 Internal Server Error",
    "rclone: 2026/11/15 17:23:04 ERROR : locks/0123456789abcdef: Delete request remove error: operation error S3: DeleteObject, https response error StatusCode: 403, RequestID: 1, HostID: , api error AccessDenied: Access Denied",
    "Remove(<lock/0123456789>) returned error, retrying after 1m18.23016133s: unexpected HTTP response (500): 500 Internal Server Error",
    "error while unlocking: context canceled",
  ],
  repositoryOpenTimedOut:
    '{"message_type":"exit_error","code":1,"message":"Fatal: unable to open repository at rclone:pluton:bucket-01/managed/app-01: error talking HTTP to rclone: Get \\"http://localhost/file-0123456789\\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"}',
  wrongKey: [
    "Stat(<config/>) returned error, retrying after 904.774335ms: unexpected HTTP response (500): 500 Internal Server Error",
    "Stat(<config/>) failed: unexpected HTTP response (500): 500 Internal Server Error",
    '{"message_type":"exit_error","code":1,"message":"Fatal: unable to open config file: unexpected HTTP response (500): 500 Internal Server Error\\nrclone:pluton:bucket-01/managed/app-01"}',
  ],
};
const STORAGE_GAVE_UP_EXIT =
  '{"message_type":"exit_error","code":1,"message":"Fatal: unable to save snapshot: unexpected HTTP response (500): 500 Internal Server Error"}';
const lines = (...parts: (string | string[])[]) =>
  `${parts.flat().join("\n")}\n`;
/**
 * Restic's retry backend after a retried call succeeded, `"%v operation successful
 * after %d retries"` (internal/global/global.go in Restic 0.19.1; not captured).
 */
const RECOVERED_UPLOAD = [
  ...CAPTURED.uploadRetried503,
  "Save(<data/0123456789>) operation successful after 1 retries",
];

type CapturedScenario = {
  name: string;
  exit: number;
  /** Killed by this signal after a hang with no new output (exit status null). */
  signal?: NodeJS.Signals;
  diagnostics: string;
  code: string;
};

for (const scenario of <CapturedScenario[]>[
  {
    // The Agent's own deadline is a separate branch that never classifies; with no
    // database job an S3 backup has no deadline, so this pins the external-signal path.
    name: "a hang with no new output (NFS hard mount) ended by an external SIGTERM after a recovered 503 retry and NFS read errors",
    exit: 0,
    signal: "SIGTERM",
    diagnostics: lines(RECOVERED_UPLOAD, CAPTURED.sourceReadFailures),
    code: "restic-backup-failed",
  },
  {
    name: "a SIGKILL (OOM) after a recovered 503 retry",
    exit: 0,
    signal: "SIGKILL",
    diagnostics: lines(RECOVERED_UPLOAD),
    code: "restic-backup-failed",
  },
  {
    // Restic 0.19.1 main.go: context.Canceled exits 130; the message is synthetic.
    name: "exit 130 (service stop) with recovered Rclone 403 and 503 lines in the tail",
    exit: 130,
    diagnostics: lines(
      CAPTURED.uploadRetried403,
      RECOVERED_UPLOAD,
      '{"message_type":"exit_error","code":130,"message":"context canceled"}',
    ),
    code: "restic-backup-failed",
  },
  {
    name: "exit 130 with recovered retries and permission-denied source errors",
    exit: 130,
    diagnostics: lines(
      RECOVERED_UPLOAD,
      CAPTURED.sourcePermissionDenied,
      '{"message_type":"exit_error","code":130,"message":"context canceled"}',
    ),
    code: "source-entry-inaccessible",
  },
  {
    // Exit 2 is a Go runtime crash; the crash text is synthetic.
    name: "exit 2 (Go runtime crash) after recovered retries",
    exit: 2,
    diagnostics: lines(
      RECOVERED_UPLOAD,
      CAPTURED.uploadRefused,
      "fatal error: runtime: out of memory",
      "goroutine 1 [running]:",
    ),
    code: "restic-backup-failed",
  },
  {
    // ErrNoSourceData in Restic 0.19.1 cmd/restic/cmd_backup.go.
    name: "exit 1 with no source data left after recovered retries",
    exit: 1,
    diagnostics: lines(
      RECOVERED_UPLOAD,
      '{"message_type":"exit_error","code":1,"message":"Fatal: all source directories/files do not exist"}',
    ),
    code: "restic-backup-failed",
  },
  {
    // `unable to save snapshot: %v` is Restic's wrapper; the local cause is synthetic.
    name: "exit 1 with a local temporary-file failure after recovered retries",
    exit: 1,
    diagnostics: lines(
      RECOVERED_UPLOAD,
      '{"message_type":"exit_error","code":1,"message":"Fatal: unable to save snapshot: write /tmp/restic-temp-pack-0123456789: no space left on device"}',
    ),
    code: "restic-backup-failed",
  },
  {
    name: "exit 1 with a local fatal error after a recovered retry and JSON source errors that look like storage",
    exit: 1,
    diagnostics: lines(
      RECOVERED_UPLOAD,
      '{"message_type":"error","error":{"message":"read @SOURCE@/nfs/Price List(2024).xlsx: connection timed out"},"during":"archival","item":"@SOURCE@/nfs/Price List(2024).xlsx"}',
      '{"message_type":"exit_error","code":1,"message":"Fatal: unable to save snapshot: synthetic local failure"}',
    ),
    code: "restic-backup-failed",
  },
  {
    // Restic 0.19.1 main.go: IsAlreadyLocked exits 11 (another lock, not storage).
    name: "exit 11 (repository already locked) after recovered retries",
    exit: 11,
    diagnostics: lines(
      RECOVERED_UPLOAD,
      '{"message_type":"exit_error","code":11,"message":"repository is already locked exclusively by PID 4242 on app-01\\nthe `unlock` command can be used to remove stale locks"}',
    ),
    code: "restic-backup-failed",
  },
  {
    // Rclone child killed alone (OOM): the bridge's permanent error (Restic 0.19.1
    // internal/backend/rclone/backend.go) in a give-up line; the lines are synthetic.
    name: "exit 1 whose only give-up line is the closed Rclone stdio connection, after a recovered 503 retry",
    exit: 1,
    diagnostics: lines(
      RECOVERED_UPLOAD,
      "Save(<data/0123456789>) returned error, retrying after 1.2s: unexpected EOF",
      "Save(<data/0123456789>) failed: rclone stdio connection already closed",
      '{"message_type":"exit_error","code":1,"message":"Fatal: unable to save snapshot: rclone stdio connection already closed"}',
    ),
    code: "restic-backup-failed",
  },
  {
    // A not-exist answer (a lock removed by another client) is permanent in Restic's
    // REST backend and gives up at once; it is no evidence of an outage.
    name: "exit 1 whose only give-up line is an HTTP 404, after a recovered 503 retry and a local fatal error",
    exit: 1,
    diagnostics: lines(
      RECOVERED_UPLOAD,
      "Load(<lock/0123456789>, 0, 0) failed: unexpected HTTP response (404): 404 Not Found",
      '{"message_type":"exit_error","code":1,"message":"Fatal: unable to save snapshot: write /tmp/restic-temp-pack-0123456789: no space left on device"}',
    ),
    code: "restic-backup-failed",
  },
  {
    name: "exit 1 whose only give-up line is an HTTP 416, after a recovered 503 retry and a local fatal error",
    exit: 1,
    diagnostics: lines(
      RECOVERED_UPLOAD,
      "Load(<data/0123456789>, 4096, 0) failed: unexpected HTTP response (416): 416 Requested Range Not Satisfiable",
      '{"message_type":"exit_error","code":1,"message":"Fatal: unable to save snapshot: synthetic local failure"}',
    ),
    code: "restic-backup-failed",
  },
  {
    // A lost lock as the first visible symptom: the give-up line alone opens the gate.
    name: "exit 1 whose only gate evidence is a lock give-up with HTTP 500 and a refused endpoint",
    exit: 1,
    diagnostics: lines(
      CAPTURED.unlockRefused.slice(3, 4),
      "Save(<lock/0123456789>) failed: unexpected HTTP response (500): 500 Internal Server Error",
      '{"message_type":"exit_error","code":1,"message":"Fatal: unable to save snapshot: context canceled"}',
    ),
    code: "target-check-transport-failed",
  },
  {
    name: "exit 3 with a recovered Rclone upload error and NFS EIO/ESTALE read errors",
    exit: 3,
    diagnostics: lines(
      CAPTURED.uploadRetried503,
      CAPTURED.sourceReadFailures,
      CAPTURED.partialExit,
    ),
    code: "restic-backup-failed",
  },
  {
    name: "exit 3 with a recovered Rclone access error and permission-denied source errors",
    exit: 3,
    diagnostics: lines(
      CAPTURED.uploadRetried403,
      CAPTURED.sourcePermissionDenied,
      CAPTURED.partialExit,
    ),
    code: "source-entry-inaccessible",
  },
  {
    name: "a JSON source error whose path and message look like storage lines",
    exit: 1,
    diagnostics: lines(
      '{"message_type":"error","error":{"message":"read @SOURCE@/nfs/Price List(2024).xlsx: connection timed out"},"during":"archival","item":"@SOURCE@/nfs/Price List(2024).xlsx"}',
      '{"message_type":"error","error":{"message":"read @SOURCE@/nfs/Save(<draft>) api error AccessDenied.txt: connection reset by peer"},"during":"archival","item":"@SOURCE@/nfs/Save(<draft>) api error AccessDenied.txt"}',
      '{"message_type":"exit_error","code":1,"message":"Fatal: unable to save snapshot: synthetic local failure"}',
    ),
    code: "restic-backup-failed",
  },
  {
    name: "a refused endpoint until Restic gave up (exit_error)",
    exit: 1,
    diagnostics: lines(
      CAPTURED.uploadRefused,
      CAPTURED.uploadGaveUp,
      CAPTURED.unlockRefused,
      STORAGE_GAVE_UP_EXIT,
    ),
    code: "target-check-transport-failed",
  },
  {
    name: "a fatal storage failure after permission-denied source errors",
    exit: 1,
    diagnostics: lines(
      CAPTURED.sourcePermissionDenied,
      CAPTURED.uploadRefused,
      CAPTURED.uploadGaveUp,
      CAPTURED.unlockRefused,
      STORAGE_GAVE_UP_EXIT,
    ),
    code: "target-check-transport-failed",
  },
  {
    name: "uploads refused with 403 until Restic gave up",
    exit: 1,
    diagnostics: lines(
      CAPTURED.uploadRetried403,
      CAPTURED.uploadGaveUp,
      CAPTURED.unlockDenied,
      STORAGE_GAVE_UP_EXIT,
    ),
    code: "target-check-access-failed",
  },
  {
    name: "uploads answered 503 until Restic gave up",
    exit: 1,
    diagnostics: lines(
      CAPTURED.uploadRetried503,
      CAPTURED.uploadGaveUp,
      STORAGE_GAVE_UP_EXIT,
    ),
    code: "target-check-transport-failed",
  },
  {
    name: "only the JSON exit_error of a repository open that timed out",
    exit: 1,
    diagnostics: lines(CAPTURED.repositoryOpenTimedOut),
    code: "target-check-transport-failed",
  },
  {
    name: "a rejected key hidden by the Rclone bridge (Stat retries, no provider text)",
    exit: 1,
    diagnostics: lines(CAPTURED.wrongKey),
    code: "restic-backup-failed",
  },
  {
    name: "more than 64 KB of source read errors before the decisive storage failure",
    exit: 1,
    diagnostics: lines(
      Array.from({ length: 600 }, () => CAPTURED.sourceReadFailures).flat(),
      CAPTURED.uploadRefused,
      CAPTURED.uploadGaveUp,
      CAPTURED.unlockRefused,
      STORAGE_GAVE_UP_EXIT,
    ),
    code: "target-check-transport-failed",
  },
  {
    name: "an early recovered 403 retry and over 64 KB of source read errors before a decisive refused endpoint",
    exit: 1,
    diagnostics: lines(
      CAPTURED.uploadRetried403,
      Array.from({ length: 600 }, () => CAPTURED.sourceReadFailures).flat(),
      CAPTURED.uploadRefused,
      CAPTURED.uploadGaveUp,
      CAPTURED.unlockRefused,
      STORAGE_GAVE_UP_EXIT,
    ),
    code: "target-check-transport-failed",
  },
])
  linuxExecutionTest(
    `S3: captured Restic 0.19.1 JSON output with ${scenario.name} reports ${scenario.code}`,
    async () => {
      const fixture = await createS3ExecutionFixture({
        backupExit: scenario.exit,
        backupSignal: scenario.signal,
        backupDiagnostics: scenario.diagnostics,
      });
      try {
        await assert.rejects(
          executeFilesystemBackup({
            ...s3ExecutionInput(fixture),
            payload: {
              ...s3Version5Payload,
              sourcePath: fixture.source,
              sourceDiagnosticsVersion: 1,
            },
          }),
          (error: unknown) => {
            assert.ok(error instanceof BackupFilesystemError);
            assert.equal(error.stage, "restic-backup");
            assert.equal(error.code, scenario.code);
            assert.equal(
              error.resticExit?.exitCode,
              scenario.signal ? null : scenario.exit,
            );
            assert.equal(error.resticExit?.signal, scenario.signal ?? null);
            const text = JSON.stringify(error);
            for (const leaked of [
              "example.internal",
              "192.0.2.",
              "bucket-01",
              "0123456789",
              "Price List",
              "AccessDenied",
            ])
              assert.ok(!text.includes(leaked), leaked);
            return true;
          },
        );
      } finally {
        await rm(fixture.root, { recursive: true, force: true });
      }
    },
  );

linuxExecutionTest(
  "S3: SFTP Restic backup failures keep restic-backup-failed",
  async () => {
    const fixture = await createExecutionFixture("");
    await writeFile(
      path.join(fixture.binDir, "restic"),
      `#!/usr/bin/env node
const args = process.argv.slice(2);
if (args.includes("cat") && args.includes("config")) console.log(JSON.stringify({ version: 2, id: "c".repeat(64) }));
else if (args.includes("snapshots")) process.exitCode = 1;
else if (args.includes("backup")) { process.stderr.write("api error AccessDenied: Access Denied StatusCode: 403\\n"); process.exitCode = 1; }
`,
    );
    try {
      await assert.rejects(
        executeFilesystemBackup(executionInput(fixture)),
        (error: unknown) =>
          error instanceof BackupFilesystemError &&
          error.stage === "restic-backup" &&
          error.code === "restic-backup-failed",
      );
    } finally {
      await rm(fixture.root, { recursive: true, force: true });
    }
  },
);

test("vanishedSourceEntriesVersion is a signed opt-in: version 1 only", () => {
  assert.equal(
    parseBackupFilesystemPayload({
      ...validPayload,
      vanishedSourceEntriesVersion: 1,
    }).vanishedSourceEntriesVersion,
    1,
  );
  assert.equal(
    parseBackupFilesystemPayload(validPayload).vanishedSourceEntriesVersion,
    undefined,
  );
  for (const value of [2, "1", true, null])
    assert.throws(
      () =>
        parseBackupFilesystemPayload({
          ...validPayload,
          vanishedSourceEntriesVersion: value,
        }),
      /Vanished source entries version is unsupported/,
    );
});

test("vanished entries are tolerated up to 100 or 1% of what Restic saw, never above 10%", () => {
  assert.equal(vanishedSourceEntriesTolerated(0, 1000), false);
  assert.equal(vanishedSourceEntriesTolerated(1, 9), true);
  assert.equal(vanishedSourceEntriesTolerated(1, 8), false, "more than 10%");
  assert.equal(vanishedSourceEntriesTolerated(14, 0), false, "everything vanished");
  assert.equal(vanishedSourceEntriesTolerated(100, 66_000), true);
  assert.equal(vanishedSourceEntriesTolerated(700, 66_000), false);
  assert.equal(vanishedSourceEntriesTolerated(3_960, 392_700), true);
  assert.equal(vanishedSourceEntriesTolerated(5_000, 392_700), false);
  assert.equal(vanishedSourceEntriesTolerated(Number.NaN, 10), false);
  assert.equal(vanishedSourceEntriesTolerated(1, Number.NaN), false);
});

function resticWithRecords(input: {
  records: readonly Record<string, unknown>[];
  status: number;
  filesProcessed: number;
  removeRoot?: string;
}): string {
  const removal = input.removeRoot
    ? "rmSync(" + JSON.stringify(input.removeRoot) + ", { recursive: true, force: true });"
    : "";
  return [
    "#!/usr/bin/env node",
    'import { rmSync } from "node:fs";',
    "const args = process.argv.slice(2);",
    "if (args.includes('cat')) console.log(JSON.stringify({version:2,id:'c'.repeat(64)}));",
    "if (args.includes('backup')) {",
    "  for (const record of " +
      JSON.stringify(input.records) +
      ') process.stderr.write(JSON.stringify(record) + "\\n");',
    "  " + removal,
    '  process.stdout.write(JSON.stringify({message_type:"summary",snapshot_id:"abcdef0123456789",files_new:1,files_changed:0,files_unmodified:0,dirs_new:0,dirs_changed:0,dirs_unmodified:0,data_blobs:1,tree_blobs:1,data_added:10,data_added_packed:10,total_files_processed:' +
      input.filesProcessed +
      ',total_bytes_processed:10,total_duration:1}) + "\\n");',
    "  process.exitCode = " + input.status + ";",
    "}",
    "",
  ].join("\n");
}

const vanishedRecord = (source: string, relative: string) => ({
  message_type: "error",
  during: "archival",
  item: path.join(source, relative),
  error: {
    message: "lstat " + path.join(source, relative) + ": no such file or directory",
  },
});

for (const status of [0, 3])
  linuxExecutionTest(
    `with the opt-in, entries that vanished mid-backup keep the snapshot (exit ${status})`,
    async () => {
      const fixture = await createExecutionFixture("");
      try {
        await writeFile(
          path.join(fixture.binDir, "restic"),
          resticWithRecords({
            records: [
              vanishedRecord(fixture.source, "ab/0123abcd"),
              vanishedRecord(fixture.source, ".git/index.lock"),
            ],
            status,
            filesProcessed: 1000,
          }),
        );
        const input = executionInput(fixture);
        const result = await executeFilesystemBackup({
          ...input,
          payload: {
            ...input.payload,
            sourceDiagnosticsVersion: 1,
            vanishedSourceEntriesVersion: 1,
          },
        });
        assert.equal(result.snapshotId, "abcdef0123456789");
        assert.deepEqual(result.sourceWarnings, { vanishedEntries: 2 });
        assert.ok(
          !JSON.stringify(result).includes("index.lock"),
          "no path leaves the Agent",
        );
      } finally {
        await rm(fixture.root, { recursive: true, force: true });
      }
    },
  );

linuxExecutionTest(
  "without the opt-in, a vanished entry still fails the backup as before",
  async () => {
    const fixture = await createExecutionFixture("");
    try {
      await writeFile(
        path.join(fixture.binDir, "restic"),
        resticWithRecords({
          records: [vanishedRecord(fixture.source, "ab/0123abcd")],
          status: 3,
          filesProcessed: 1000,
        }),
      );
      await assert.rejects(
        executeFilesystemBackup(executionInput(fixture)),
        (error: unknown) =>
          error instanceof BackupFilesystemError &&
          error.code === "source-missing" &&
          error.stage === "restic-backup",
      );
    } finally {
      await rm(fixture.root, { recursive: true, force: true });
    }
  },
);

const refusedVanishedCases: {
  name: string;
  records: (source: string) => Record<string, unknown>[];
  status: number;
  expected: string;
}[] = [
  {
    name: "an unreadable entry next to a vanished one",
    records: (source) => [
      vanishedRecord(source, "ab/0123abcd"),
      {
        message_type: "error",
        during: "archival",
        item: path.join(source, "cd/secret"),
        error: { message: "open: permission denied" },
      },
    ],
    status: 3,
    expected: "source-entry-inaccessible",
  },
  {
    name: "a read error that is not a missing entry",
    records: (source) => [
      vanishedRecord(source, "ab/0123abcd"),
      {
        message_type: "error",
        during: "archival",
        item: path.join(source, "nfs/ledger.dat"),
        error: { message: "read: stale NFS file handle" },
      },
    ],
    status: 3,
    expected: "source-missing",
  },
  {
    name: "the source root itself",
    records: (source) => [
      {
        message_type: "error",
        during: "scan",
        item: source,
        error: { message: "lstat " + source + ": no such file or directory" },
      },
    ],
    status: 3,
    expected: "source-missing",
  },
  {
    name: "more vanished entries than the limit",
    records: (source) =>
      Array.from({ length: 120 }, (_, index) =>
        vanishedRecord(source, `ab/file-${index}`),
      ),
    status: 3,
    expected: "source-missing",
  },
  {
    name: "a fatal Restic exit",
    records: (source) => [vanishedRecord(source, "ab/0123abcd")],
    status: 1,
    expected: "source-missing",
  },
];

for (const item of refusedVanishedCases)
  linuxExecutionTest(
    `with the opt-in, ${item.name} still fails the backup`,
    async () => {
      const fixture = await createExecutionFixture("");
      try {
        await writeFile(
          path.join(fixture.binDir, "restic"),
          resticWithRecords({
            records: item.records(fixture.source),
            status: item.status,
            filesProcessed: 1000,
          }),
        );
        const input = executionInput(fixture);
        await assert.rejects(
          executeFilesystemBackup({
            ...input,
            payload: {
              ...input.payload,
              sourceDiagnosticsVersion: 1,
              vanishedSourceEntriesVersion: 1,
            },
          }),
          (error: unknown) =>
            error instanceof BackupFilesystemError &&
            error.code === item.expected &&
            error.stage === "restic-backup",
        );
      } finally {
        await rm(fixture.root, { recursive: true, force: true });
      }
    },
  );

linuxExecutionTest(
  "with the opt-in, a source root gone after the run fails the backup",
  async () => {
    const fixture = await createExecutionFixture("");
    try {
      await writeFile(
        path.join(fixture.binDir, "restic"),
        resticWithRecords({
          records: [vanishedRecord(fixture.source, "ab/0123abcd")],
          status: 3,
          filesProcessed: 1000,
          removeRoot: fixture.source,
        }),
      );
      const input = executionInput(fixture);
      await assert.rejects(
        executeFilesystemBackup({
          ...input,
          payload: {
            ...input.payload,
            vanishedSourceEntriesVersion: 1,
          },
        }),
        (error: unknown) =>
          error instanceof BackupFilesystemError &&
          error.code === "source-missing",
      );
    } finally {
      await rm(fixture.root, { recursive: true, force: true });
    }
  },
);

linuxExecutionTest(
  "the Restic upload is polled through the upload check; stage boundaries keep the strict check",
  async () => {
    const fixture = await createExecutionFixture("");
    try {
      await writeFile(
        path.join(fixture.binDir, "restic"),
        [
          "#!/usr/bin/env node",
          "const args = process.argv.slice(2);",
          "if (args.includes('cat')) console.log(JSON.stringify({version:2,id:'c'.repeat(64)}));",
          "if (args.includes('backup')) setTimeout(() => {}, 60000);",
          "",
        ].join("\n"),
      );
      let strictChecks = 0;
      let uploadChecks = 0;
      const input = executionInput(fixture);
      await assert.rejects(
        executeFilesystemBackup({
          ...input,
          shouldCancel: async () => {
            strictChecks += 1;
            return false;
          },
          shouldCancelDuringUpload: async () => {
            uploadChecks += 1;
            return true;
          },
        }),
        (error: unknown) =>
          error instanceof BackupFilesystemError &&
          error.code === "cancelled" &&
          error.stage === "restic-backup" &&
          error.resticExit === undefined,
      );
      assert.ok(strictChecks >= 1, "stage boundaries still use the strict check");
      assert.equal(uploadChecks, 1, "the running upload polls only the upload check");
    } finally {
      await rm(fixture.root, { recursive: true, force: true });
    }
  },
);

test("Restic source errors are categorized only by the errno text that ends the message", () => {
  const record = (message: unknown, during: unknown) =>
    JSON.stringify({
      message_type: "error",
      error: { message },
      during,
      item: "/srv/example-app/a",
    });
  for (const [message, category] of [
    ["open /srv/example-app/a: permission denied", "EACCES"],
    ["lchown /srv/example-app/a: operation not permitted", "EPERM"],
    ["lstat /srv/example-app/a: no such file or directory", "ENOENT"],
    [
      "failed to save /srv/example-app/a: read /srv/example-app/a: input/output error",
      "EIO",
    ],
    [
      "failed to save /srv/example-app/a: read /srv/example-app/a: stale NFS file handle",
      "ESTALE",
    ],
    ["read /srv/example-app/a: stale file handle", "ESTALE"],
    ["read /srv/example-app/a: connection timed out", "ETIMEDOUT"],
    ["open /srv/example-app/a/b: not a directory", "ENOTDIR"],
    ["open /srv/example-app/a: too many levels of symbolic links", "ELOOP"],
    ["read /srv/example-app/a: connection reset by peer", "OTHER"],
    // A file name that looks like an error never picks the category.
    [
      "read /srv/example-app/permission denied/a: input/output error",
      "EIO",
    ],
    ["open /srv/example-app/no such file or directory.txt: bad", "OTHER"],
  ] as const) {
    assert.equal(
      resticSourceErrorCategory(record(message, "archival")),
      category,
      message,
    );
  }
  assert.equal(
    resticSourceErrorCategory(record("open /srv/x: permission denied", "scan")),
    "EACCES",
  );
  assert.equal(
    resticSourceErrorCategory(
      '{"message_type":"error","error":{},"during":"archival","item":"/srv/x"}',
    ),
    "OTHER",
  );
  for (const line of [
    record("open /srv/x: permission denied", "restore"),
    '{"message_type":"error","error":{"message":"open /srv/x: permission denied"}}',
    '{"message_type":"status","files_done":1}',
    '{"message_type":"exit_error","code":3,"message":"Warning: at least one source file could not be read"}',
    "Fatal: open /srv/x: permission denied",
    '{"message_type":"error",',
    '{"message_type":null}',
    record("x".repeat(70_000) + ": permission denied", "archival"),
  ])
    assert.equal(resticSourceErrorCategory(line), undefined, line.slice(0, 60));
});

test("the journal detail names the exit, categories in a fixed order and the saved snapshot", () => {
  assert.equal(
    formatResticBackupExit({
      exitCode: 3,
      signal: null,
      sourceErrors: { ESTALE: 1, EIO: 2 },
      unrecordedSnapshot: "abcdef01",
    }),
    "resticExit=3 sourceErrors=EIO:2,ESTALE:1 unrecordedSnapshot=abcdef01",
  );
  assert.equal(
    formatResticBackupExit({ exitCode: null, signal: "SIGKILL", sourceErrors: {} }),
    "resticSignal=SIGKILL",
  );
  assert.equal(
    formatResticBackupExit({
      exitCode: null,
      signal: null,
      sourceErrors: { OTHER: 1, EACCES: 0 },
    }),
    "resticExit=unknown sourceErrors=OTHER:1",
  );
});

const sourceErrorRecord = (
  source: string,
  relative: string,
  errno: string,
  during = "archival",
) => ({
  message_type: "error",
  during,
  item: path.join(source, relative),
  error: {
    message:
      "failed to save " +
      path.join(source, relative) +
      ": read " +
      path.join(source, relative) +
      ": " +
      errno,
  },
});

/** No path, file name or Restic message text reaches the error the runtime logs. */
function assertNoSourceDetail(error: BackupFilesystemError, source: string) {
  const text = JSON.stringify(error) + formatResticBackupExit(error.resticExit!);
  for (const leaked of [
    source,
    "nfs/",
    "report.dat",
    "ledger.dat",
    "input/output",
    "stale NFS",
    "permission denied",
  ])
    assert.ok(!text.includes(leaked), leaked);
}

linuxExecutionTest(
  "exit 3 with NFS read errors stays restic-backup-failed and keeps the exit, categories and saved snapshot for the journal",
  async () => {
    const fixture = await createExecutionFixture("");
    try {
      await writeFile(
        path.join(fixture.binDir, "restic"),
        resticWithRecords({
          records: [
            sourceErrorRecord(fixture.source, "nfs/report.dat", "input/output error"),
            sourceErrorRecord(fixture.source, "nfs/ledger.dat", "stale NFS file handle"),
          ],
          status: 3,
          filesProcessed: 1000,
        }),
      );
      const input = executionInput(fixture);
      await assert.rejects(
        executeFilesystemBackup({
          ...input,
          payload: { ...input.payload, sourceDiagnosticsVersion: 1 },
        }),
        (error: unknown) => {
          assert.ok(error instanceof BackupFilesystemError);
          assert.equal(error.stage, "restic-backup");
          assert.equal(error.code, "restic-backup-failed");
          assert.equal(error.sourceDiagnostics, undefined);
          assert.deepEqual(error.resticExit, {
            exitCode: 3,
            signal: null,
            sourceErrors: { EIO: 1, ESTALE: 1 },
            unrecordedSnapshot: "abcdef01",
          });
          assert.equal(
            formatResticBackupExit(error.resticExit!),
            "resticExit=3 sourceErrors=EIO:1,ESTALE:1 unrecordedSnapshot=abcdef01",
          );
          assertNoSourceDetail(error, fixture.source);
          return true;
        },
      );
    } finally {
      await rm(fixture.root, { recursive: true, force: true });
    }
  },
);

linuxExecutionTest(
  "exit 3 with permission-denied entries keeps its source code and diagnostics, plus the exit for the journal",
  async () => {
    const fixture = await createExecutionFixture("");
    try {
      await writeFile(
        path.join(fixture.binDir, "restic"),
        resticWithRecords({
          records: [
            sourceErrorRecord(fixture.source, "app/locked-dir", "permission denied", "scan"),
            sourceErrorRecord(fixture.source, "app/unreadable.txt", "permission denied"),
          ],
          status: 3,
          filesProcessed: 1000,
        }),
      );
      const input = executionInput(fixture);
      await assert.rejects(
        executeFilesystemBackup({
          ...input,
          payload: { ...input.payload, sourceDiagnosticsVersion: 1 },
        }),
        (error: unknown) => {
          assert.ok(error instanceof BackupFilesystemError);
          assert.equal(error.code, "source-entry-inaccessible");
          assert.equal(error.sourceDiagnostics?.problemCount, 2);
          assert.deepEqual(error.resticExit, {
            exitCode: 3,
            signal: null,
            sourceErrors: { EACCES: 2 },
            unrecordedSnapshot: "abcdef01",
          });
          return true;
        },
      );
    } finally {
      await rm(fixture.root, { recursive: true, force: true });
    }
  },
);

linuxExecutionTest(
  "a Restic killed by a signal before its summary is logged with the signal and no snapshot",
  async () => {
    const fixture = await createExecutionFixture("");
    try {
      await writeFile(
        path.join(fixture.binDir, "restic"),
        [
          "#!/usr/bin/env node",
          "const args = process.argv.slice(2);",
          "if (args.includes('cat')) console.log(JSON.stringify({version:2,id:'c'.repeat(64)}));",
          "if (args.includes('backup')) process.stderr.write(" +
            JSON.stringify(
              JSON.stringify(
                sourceErrorRecord(fixture.source, "nfs/report.dat", "input/output error"),
              ) + "\n",
            ) +
            ", () => process.kill(process.pid, 'SIGKILL'));",
          "",
        ].join("\n"),
      );
      await assert.rejects(
        executeFilesystemBackup(executionInput(fixture)),
        (error: unknown) => {
          assert.ok(error instanceof BackupFilesystemError);
          assert.equal(error.code, "restic-backup-failed");
          assert.deepEqual(error.resticExit, {
            exitCode: null,
            signal: "SIGKILL",
            sourceErrors: { EIO: 1 },
          });
          assert.equal(
            formatResticBackupExit(error.resticExit!),
            "resticSignal=SIGKILL sourceErrors=EIO:1",
          );
          assertNoSourceDetail(error, fixture.source);
          return true;
        },
      );
    } finally {
      await rm(fixture.root, { recursive: true, force: true });
    }
  },
);

linuxExecutionTest(
  "with the opt-in, refusing too many vanished entries names the snapshot Restic saved",
  async () => {
    const fixture = await createExecutionFixture("");
    try {
      await writeFile(
        path.join(fixture.binDir, "restic"),
        resticWithRecords({
          records: Array.from({ length: 120 }, (_, index) =>
            vanishedRecord(fixture.source, `ab/file-${index}`),
          ),
          status: 3,
          filesProcessed: 1000,
        }),
      );
      const input = executionInput(fixture);
      await assert.rejects(
        executeFilesystemBackup({
          ...input,
          payload: {
            ...input.payload,
            sourceDiagnosticsVersion: 1,
            vanishedSourceEntriesVersion: 1,
          },
        }),
        (error: unknown) => {
          assert.ok(error instanceof BackupFilesystemError);
          assert.equal(error.code, "source-missing");
          assert.equal(error.sourceDiagnostics?.problemCount, 120);
          assert.deepEqual(error.resticExit, {
            exitCode: 3,
            signal: null,
            sourceErrors: { ENOENT: 120 },
            unrecordedSnapshot: "abcdef01",
          });
          return true;
        },
      );
    } finally {
      await rm(fixture.root, { recursive: true, force: true });
    }
  },
);

linuxExecutionTest(
  "a successful backup carries no Restic exit detail",
  async () => {
    const fixture = await createExecutionFixture("");
    try {
      const result = await executeFilesystemBackup(executionInput(fixture));
      assert.equal(result.snapshotId, "abcdef0123456789");
      assert.ok(!("resticExit" in result));
    } finally {
      await rm(fixture.root, { recursive: true, force: true });
    }
  },
);