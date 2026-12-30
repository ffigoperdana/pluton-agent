/* Ubuntu 14.04 side of the reviewed transaction in ../lib/upgrade-agent.cjs: Upstart
 * instead of systemd, and a verified prebuilt package instead of a source build.
 * Started by install-agent-ubuntu1404.sh from the package it has just verified. */
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const engine = require("../lib/upgrade-agent.cjs");
const runtime = require("../lib/upgrade-runtime.cjs");
const {
  GuardFailure,
  commandFailure,
  atStage,
  formatFailure,
} = require("../lib/upgrade-diagnostics.cjs");

const MARKER = "distribution=pluton-agent-ubuntu1404-v1";
const ACCOUNT = "pluton-agent";
const PROFILE = "pluton-agent (enforce)";
const UPGRADE_INFO = JSON.stringify({
  version: 1,
  activityFile: "source-access-activity.json",
  holdDirectory: ".upgrade-lock",
});

function requireSafe(condition, message, code) {
  if (!condition) throw new GuardFailure(message, code);
}
const exists = (file) =>
  fs.lstatSync(file, { throwIfNoEntry: false }) !== undefined;
const pause = (milliseconds) =>
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, milliseconds);

/** Settled job states only; undefined while Upstart moves between them. */
function parseJobStatus(text) {
  const match =
    /^pluton-agent (?:(stop)\/waiting|start\/(?:running, process ([1-9][0-9]*)|(post-stop), process [1-9][0-9]*))$/m.exec(
      text,
    );
  return (
    match && {
      stopped: Boolean(match[1]),
      // The Agent ended by itself and waits for its next start.
      restarting: Boolean(match[3]),
      pid: Number(match[2] || 0),
    }
  );
}

/** Exact command line of the Agent after the loader has started Node.js. */
function agentCommand(install) {
  const lib = `${install}/runtime/lib`;
  return [
    `${lib}/ld-linux-x86-64.so.2`,
    "--inhibit-cache",
    "--library-path",
    lib,
    `${install}/runtime/libexec/node`,
    `${install}/app/dist/index.js`,
    "run",
  ];
}

/** 512 MiB of headroom plus the new copy and the rollback copy, or the latter only
 * when the new copy is already on the disk. */
function validateDisk(availableKiB, installedKiB, copies = 2) {
  requireSafe(
    installedKiB > 0 && availableKiB >= copies * installedKiB + 512 * 1024,
    "Insufficient free disk for the upgrade and its rollback copy.",
    "FILESYSTEM_NO_SPACE",
  );
}

function ubuntu1404Context(packageRoot, packageSha256) {
  requireSafe(
    process.platform === "linux" && process.getuid() === 0,
    "Linux root context is required.",
  );
  const cleanEnv = { PATH: "/usr/sbin:/usr/bin:/sbin:/bin", LANG: "C" };
  function run(file, args, options = {}) {
    const { failureCode, timeoutCode, ...executionOptions } = options;
    try {
      return execFileSync(file, args, {
        env: cleanEnv,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        timeout: 60_000,
        ...executionOptions,
      }).trim();
    } catch (error) {
      throw commandFailure(error, failureCode, timeoutCode);
    }
  }
  const asAgent = (program, args, options) =>
    run(
      "/sbin/start-stop-daemon",
      [
        "--start",
        "--quiet",
        "--pidfile",
        "/nonexistent/pluton-agent.pid",
        "--chuid",
        `${ACCOUNT}:${ACCOUNT}`,
        "--startas",
        program,
        "--",
        ...args,
      ],
      options,
    );
  const install = "/opt/pluton-agent";
  const c = {
    install,
    state: "/var/lib/pluton-agent",
    config: "/etc/pluton-agent.env",
    unit: "/etc/init/pluton-agent.conf",
    policy: "/etc/pluton-agent",
    backups: "/var/lib/pluton-agent-upgrades",
    app: `${install}/app`,
    runtime: `${install}/runtime`,
    node: `${install}/runtime/bin/node`,
    hold: `${install}/.upgrade-lock`,
    provenance: `${install}/.verified-install`,
    owner: 0,
    enforceModes: true,
    // The package always replaces runtime and application together.
    runtimeChange: true,
    sync: engine.syncDirectory,
    checkpoint: () => {},
    verifyReceipt: (file) => engine.protectedPath(file),
    processAlive: (pid) => {
      if (!Number.isInteger(pid) || pid <= 1) return true;
      try {
        process.kill(pid, 0);
        return true;
      } catch (error) {
        return error.code !== "ESRCH";
      }
    },
  };
  c.commit = /^commit=([a-f0-9]{40})$/m.exec(
    fs.readFileSync(path.join(packageRoot, "PACKAGE"), "utf8"),
  )?.[1];
  requireSafe(c.commit, "The package does not name its source commit.");
  requireSafe(
    fs.readFileSync(c.provenance, "utf8").split("\n").includes(MARKER),
    "Only an installation of the Ubuntu 14.04 package can be upgraded here.",
  );
  c.agentUid = Number(run("/usr/bin/id", ["-u", ACCOUNT]));
  c.agentGid = Number(run("/usr/bin/id", ["-g", ACCOUNT]));
  requireSafe(
    c.agentUid > 0 && Number.isInteger(c.agentGid),
    "Existing unprivileged Agent account is required.",
  );

  const job = () => {
    for (let i = 0; i < 20; i++) {
      const state = parseJobStatus(run("/sbin/initctl", ["status", ACCOUNT]));
      if (state) return state;
      pause(500);
    }
    throw new GuardFailure("The Upstart job is not in a settled state.");
  };
  // Upstart keeps no cgroup, so every process of the account counts as the Agent's.
  // A container may use the same numeric user ID, but in another PID namespace.
  const namespace = fs.readlinkSync("/proc/self/ns/pid");
  const processes = () =>
    fs.readdirSync("/proc").flatMap((name) => {
      if (!/^[1-9][0-9]*$/.test(name)) return [];
      try {
        const uid = /^Uid:\s+([0-9]+)/m.exec(
          fs.readFileSync(`/proc/${name}/status`, "utf8"),
        )[1];
        return Number(uid) === c.agentUid &&
          fs.readlinkSync(`/proc/${name}/ns/pid`) === namespace
          ? [Number(name)]
          : [];
      } catch (error) {
        // It ended meanwhile; old kernels then report EACCES for its namespace.
        if (error.code === "ESRCH" || !exists(`/proc/${name}`)) return [];
        throw error;
      }
    });
  const isAgent = (pid) =>
    JSON.stringify(
      fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0").slice(0, -1),
    ) === JSON.stringify(agentCommand(install)) &&
    (!confined() ||
      fs.readFileSync(`/proc/${pid}/attr/current`, "utf8").trim() === PROFILE);
  const confined = () =>
    /^exec .* --apparmor$/m.test(fs.readFileSync(c.unit, "utf8"));

  // A live Agent holds the activity file. This transaction may hold it itself, and one
  // left by a dead process is for the checks of the transaction, not for waiting.
  const agentIsWorking = () => {
    try {
      const { pid } = JSON.parse(
        fs.readFileSync(path.join(c.state, "source-access-activity.json"), "utf8"),
      );
      return pid !== process.pid && c.processAlive(pid);
    } catch (error) {
      return error.code !== "ENOENT";
    }
  };
  // The same check must pass, only not at once: a heartbeat takes about a second and
  // starts short-lived children, for example to ask a tool for its version, and such a
  // child can outlive its parent for a moment. A backup takes longer and is refused.
  const eventually = (check) => {
    const deadline = Date.now() + 20_000;
    for (;;) {
      try {
        return check();
      } catch (error) {
        if (!(error instanceof GuardFailure) || Date.now() > deadline)
          throw error;
        pause(250);
      }
    }
  };
  c.whenIdle = (check) => {
    const assertNotWorking = () =>
      requireSafe(
        !agentIsWorking(),
        "Agent operation is active; nothing was stopped. Retry after drain.",
      );
    eventually(() => {
      assertNotWorking();
      check();
      assertNotWorking();
    });
  };

  let env;
  c.service = {
    active: () => !job().stopped,
    // No process at all is idle too: a failed version waits for its next start.
    assertIdle: () =>
      eventually(() => {
        const { pid } = job();
        requireSafe(
          processes().every((other) => other === pid),
          "Agent has active/unknown child operations; nothing was stopped.",
        );
      }),
    assertEmpty: () =>
      eventually(() =>
        requireSafe(
          job().stopped && processes().length === 0,
          "Agent processes did not drain.",
        ),
      ),
    stop: () => {
      if (!job().stopped)
        run("/sbin/initctl", ["stop", ACCOUNT], { timeout: 120_000 });
    },
    start: () =>
      run("/sbin/initctl", ["start", ACCOUNT], {
        failureCode: "AGENT_START_FAILED",
        timeoutCode: "AGENT_START_TIMEOUT",
      }),
    health: () => {
      const first = job().pid;
      // Upstart reports "running" while the start script still loads the profile.
      let started = false;
      for (let i = 0; first && !started && i < 40; i++) {
        started = exists(`/proc/${first}/cmdline`) && isAgent(first);
        if (!started) pause(500);
      }
      requireSafe(started, "Agent did not start.", "AGENT_NOT_RUNNING");
      asAgent(c.node, [path.join(c.app, "dist/index.js"), "check"], {
        env: { ...cleanEnv, ...env },
        failureCode: "AGENT_HEARTBEAT_FAILED",
        timeoutCode: "AGENT_HEALTH_TIMEOUT",
      });
      pause(3000);
      requireSafe(
        job().pid === first && isAgent(first),
        "Agent did not remain healthy.",
        "AGENT_NOT_STABLE",
      );
    },
  };

  const loadEnvironment = () => {
    env = engine.parseEnvironment(fs.readFileSync(c.config, "utf8"));
    requireSafe(
      (env.PLUTON_AGENT_DATA_DIR || c.state) === c.state &&
        (env.PLUTON_AGENT_BIN_DIR || `${install}/bin`) === `${install}/bin` &&
        (!env.PLUTON_AGENT_SOURCE_POLICY_FILE ||
          env.PLUTON_AGENT_SOURCE_POLICY_FILE ===
            `${c.policy}/source-access.json`),
      "Custom state/tool/policy paths require a separately reviewed upgrade.",
    );
  };
  c.preflight = () => {
    for (const file of [c.config, c.unit, c.node, c.provenance])
      engine.protectedPath(file);
    engine.protectedPath(install, true);
    for (const directory of [c.backups, c.policy])
      if (exists(directory)) engine.protectedPath(directory, true);
    requireSafe(
      !exists(c.backups) || (fs.statSync(c.backups).mode & 0o777) === 0o700,
      "Existing upgrade backup directory must be root-private (0700).",
    );
    requireSafe(
      !exists("/etc/init/pluton-agent.override"),
      "An Upstart override requires operator review.",
    );
    loadEnvironment();
    requireSafe(
      !run("/usr/bin/id", ["-nG", ACCOUNT])
        .split(/\s+/)
        .some((group) => ["docker", "root", "sudo", "wheel"].includes(group)),
      "Agent account has a privileged group; no account changes were made.",
    );
    const state = fs.lstatSync(c.state),
      identity = fs.lstatSync(path.join(c.state, "identity.json"));
    requireSafe(
      fs.realpathSync(c.state) === c.state &&
        state.isDirectory() &&
        state.uid === c.agentUid &&
        !(state.mode & 0o077) &&
        identity.isFile() &&
        identity.uid === c.agentUid &&
        !(identity.mode & 0o077),
      "Existing private identity/state protection is invalid.",
    );
    engine.identityBinding(c.state);
    engine.treeDigest(c.app);
    asAgent(c.node, ["-v"]);
    asAgent(c.node, [path.join(c.app, "dist/index.js"), "--help"]);
    for (const tool of ["restic", "rclone"])
      asAgent(`${install}/bin/${tool}`, ["version"]);
    for (const key of [
      "PLUTON_AGENT_CA_FILE",
      "PLUTON_AGENT_CLIENT_CERT_FILE",
      "PLUTON_AGENT_CLIENT_KEY_FILE",
    ])
      if (env[key]) asAgent("/usr/bin/test", ["-r", env[key]]);
    const kibibytes = (command, args, column) =>
      Number(
        run(command, args).split("\n").at(-1).trim().split(/\s+/)[column],
      );
    const installed =
      kibibytes("/usr/bin/du", ["-sk", c.app], 0) +
      kibibytes("/usr/bin/du", ["-sk", c.runtime], 0);
    for (const base of [install, exists(c.backups) ? c.backups : "/var/lib"])
      validateDisk(
        kibibytes("/bin/df", ["-Pk", base], 3),
        installed,
        c.built ? 1 : 2,
      );
    if (!job().stopped)
      requireSafe(
        run(c.node, [path.join(c.app, "dist/index.js"), "--upgrade-info"]) ===
          UPGRADE_INFO,
        "Running Agent lacks upgrade protocol v1; safely drain and stop it first.",
      );
    // Last, so that little time passes until the transaction holds the Agent.
    c.whenIdle(() => {
      engine.assertLocallyDrained(c);
      c.service.assertIdle();
      const { pid, restarting } = job();
      requireSafe(
        !restarting,
        "The installed Agent keeps restarting; review its log and stop it first.",
      );
      requireSafe(
        !pid || isAgent(pid),
        "Running process or its AppArmor profile differs from the installed Agent.",
      );
    });
  };
  c.build = (id, next) => {
    engine.copyApp(path.join(packageRoot, "app"), next, c);
    runtime.copy(
      path.join(packageRoot, "runtime"),
      path.join(install, `.next-runtime-${id}`),
      c,
      engine.syncTree,
    );
    c.sync(install);
    c.built = true;
  };
  c.verifyCandidate = (app) => {
    const next = path.join(
      install,
      path.basename(app).replace(".next-", ".next-runtime-"),
    );
    const manifest = JSON.parse(
      fs.readFileSync(path.join(app, "package.json"), "utf8"),
    );
    requireSafe(
      manifest.name === "@plutonhq/pluton-agent" &&
        !Object.keys(manifest.dependencies || {}).length,
      "Unexpected Agent artifact/runtime dependency.",
    );
    requireSafe(
      asAgent(path.join(next, "bin/node"), [
        path.join(app, "dist/index.js"),
        "--upgrade-info",
      ]) === UPGRADE_INFO,
      "Candidate lacks service-account access or the supported upgrade hold protocol.",
    );
    for (const tool of ["restic", "rclone"]) {
      asAgent(path.join(next, "libexec", tool), ["version"]);
      // bin is not replaced, so both versions must use the same links.
      for (const root of [install, packageRoot])
        requireSafe(
          fs.readlinkSync(path.join(root, "bin", tool)) ===
            `../runtime/libexec/${tool}`,
          "Unexpected private tool layout.",
        );
    }
  };
  c.writeProvenance = () => {
    const record = run(
      "/bin/bash",
      [
        "-Eeuo",
        "pipefail",
        "-c",
        'source "$1/installers/ubuntu-14.04/install-agent-ubuntu1404.sh"; installation_record "$1" "$2" "$3"',
        "agent-integrity",
        packageRoot,
        packageSha256,
        install,
      ],
      {
        timeout: 5 * 60_000,
        failureCode: "PROVENANCE_FAILED",
        timeoutCode: "PROVENANCE_TIMEOUT",
      },
    );
    requireSafe(
      record.split("\n").includes(MARKER) &&
        /^tree=[a-f0-9]{64}$/m.test(record),
      "Artifact integrity could not be established.",
    );
    engine.durableWrite(c.provenance, `${record}\n`, c.sync, 0o644);
  };
  // Rollback runs without the preflight, but its health check needs these values.
  c.loadEnvironment = loadEnvironment;
  // An upgrade notes its activity file in the receipt, so that a rollback recognizes
  // it. A manual rollback writes a new one without that note and could not be repeated
  // after an interruption. Note it here, and only if it names this very transaction
  // and everything that took part in it has ended.
  c.resumeRollback = (id) => {
    const receiptFile = path.join(c.backups, id, "receipt.json");
    const activity = path.join(c.state, "source-access-activity.json");
    if (![receiptFile, activity, c.hold].every(exists)) return;
    c.verifyReceipt(receiptFile);
    const receipt = JSON.parse(fs.readFileSync(receiptFile, "utf8"));
    const owner = JSON.parse(
      fs.readFileSync(path.join(c.hold, "owner.json"), "utf8"),
    );
    const token = fs.readFileSync(activity, "utf8");
    const fence = JSON.parse(token);
    if (
      receipt.id === id &&
      owner.id === id &&
      !c.processAlive(owner.pid) &&
      fence.operationId === id &&
      fence.agentId === engine.identityBinding(c.state).agentId &&
      !c.processAlive(fence.pid) &&
      receipt.activity !== token
    )
      engine.durableWrite(
        receiptFile,
        `${JSON.stringify({ ...receipt, activity: token }, null, 2)}\n`,
        c.sync,
      );
  };
  return c;
}

function main([mode, packageRoot, packageSha256, id]) {
  const c = atStage("CONTEXT", () => {
    requireSafe(
      (["upgrade", "check"].includes(mode) && !id) || (mode === "rollback" && id),
      "Unsupported upgrade invocation.",
    );
    return ubuntu1404Context(packageRoot, packageSha256);
  });
  if (mode === "check") {
    atStage("PREFLIGHT", () => {
      c.preflight();
      requireSafe(
        !exists(c.hold) &&
          !exists(path.join(c.state, "source-access-activity.json")),
        "Operation/upgrade hold remains; preflight is not ready.",
      );
    });
    console.log(
      `Read-only local preflight PASS. Package commit: ${c.commit}. Server plans/queued requests require operator review. Nothing was changed.`,
    );
    return;
  }
  const result =
    mode === "rollback"
      ? atStage("MANUAL_ROLLBACK", () => {
          c.loadEnvironment();
          c.whenIdle(() => {});
          c.resumeRollback(id);
          return engine.rollback(c, id);
        })
      : engine.upgrade(c);
  console.log(
    `Agent transaction ${result.phase}. Upgrade ID: ${result.id}. Package commit: ${c.commit}. Rollback artifacts retained privately.`,
  );
}

if (require.main === module) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    // Deliberately omit subprocess output/configuration/credentials.
    console.error(formatFailure(error));
    if (process.argv[2] === "rollback")
      console.error(
        'The rollback did not finish. If "status" names an interrupted upgrade or rollback, correct the cause and repeat this command.',
      );
    process.exitCode = 1;
  }
}
module.exports = {
  MARKER,
  parseJobStatus,
  agentCommand,
  validateDisk,
  ubuntu1404Context,
};
