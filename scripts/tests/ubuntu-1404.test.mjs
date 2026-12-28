import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import test from 'node:test';

const root = path.resolve(import.meta.dirname, '../..');
const read = (file) => readFileSync(path.join(root, file), 'utf8').replace(/\r\n/g, '\n');
const standard = read('installers/install-agent.sh');
const installer = read('installers/ubuntu-14.04/install-agent-ubuntu1404.sh');
const upgrade = createRequire(import.meta.url)('../../installers/ubuntu-14.04/upgrade-ubuntu1404.cjs');

test('the Ubuntu 14.04 installer carries exact copies of the shared installer functions', () => {
  const shared = installer.split('# --- Shared functions')[1].split('# --- End of the shared functions')[0];
  const functions = shared.match(/^[a-z_]+\(\) \{\n[\s\S]*?^\}\n/gm);
  assert.equal(functions.length, 19);
  for (const text of functions) assert.ok(standard.includes('\n' + text), 'Differs from install-agent.sh: ' + text.split('(')[0]);
  // Nothing but these functions may hide between the two marker comments.
  assert.equal(functions.reduce((rest, text) => rest.replace(text, ''), shared).replace(/^#.*$/gm, '').split('\n').slice(1).join('').trim(), '');
});

test('the standard installer still refuses Ubuntu 14.04, and each distribution refuses the other', () => {
  assert.match(standard, /^\t\tubuntu:22\.04\|ubuntu:24\.04\|debian:13\) ;;$/m);
  assert.match(installer, /== 'ubuntu:14\.04' \]\]/);
  assert.equal(upgrade.MARKER, 'distribution=pluton-agent-ubuntu1404-v1');
  assert.match(installer, /MARKER="distribution=\$PACKAGE_NAME-v1"/);
  const { provenanceEligibility } = createRequire(import.meta.url)('../../installers/lib/upgrade-agent.cjs');
  for (const mode of ['upgrade', 'migrate'])
    assert.throws(() => provenanceEligibility(`format=1\n${upgrade.MARKER}\nversion=0.9.2\n`, mode));
});

test('production Agent code never depends on the path of its own executable', () => {
  // On Ubuntu 14.04 Node.js is started through a private loader: process.execPath
  // is that loader, so starting it again would not start Node.js.
  const files = readdirSync(path.join(root, 'agent/src')).filter((name) => name.endsWith('.ts') && !name.endsWith('.test.ts'));
  assert.ok(files.length > 10);
  for (const name of files)
    assert.doesNotMatch(read('agent/src/' + name), /execPath|execArgv|argv0|process\.argv\[0\]|\bfork\s*\(|node:cluster|node:worker_threads/, name);
});

test('the private library path never becomes an environment variable', () => {
  const launcher = read('installers/ubuntu-14.04/node-launcher.sh');
  assert.match(launcher, /ld-linux-x86-64\.so\.2" --inhibit-cache --library-path /);
  for (const file of readdirSync(path.join(root, 'installers/ubuntu-14.04')))
    assert.doesNotMatch(read('installers/ubuntu-14.04/' + file), /LD_LIBRARY_PATH|LD_PRELOAD/, file);
});

test('job status and running command are matched exactly', () => {
  const status = (text) => upgrade.parseJobStatus(text);
  assert.deepEqual(status('pluton-agent start/running, process 4242'), { stopped: false, restarting: false, pid: 4242 });
  assert.deepEqual(status('pluton-agent stop/waiting'), { stopped: true, restarting: false, pid: 0 });
  assert.deepEqual(status('pluton-agent start/post-stop, process 7'), { stopped: false, restarting: true, pid: 0 });
  for (const text of ['', 'pluton-agent start/spawned, process 7', 'pluton-agent stop/killed, process 7', 'other start/running, process 7', 'pluton-agent start/running'])
    assert.ok(!status(text), text);
  assert.deepEqual(upgrade.agentCommand('/opt/pluton-agent').slice(-3), ['/opt/pluton-agent/runtime/libexec/node', '/opt/pluton-agent/app/dist/index.js', 'run']);
});

test('the upgrade needs room for the new copy, a spare copy and 512 MiB', () => {
  assert.doesNotThrow(() => upgrade.validateDisk(2 * 240_000 + 512 * 1024, 240_000));
  assert.throws(() => upgrade.validateDisk(2 * 240_000 + 512 * 1024 - 1, 240_000));
  // The new copy is on the disk already when the check is repeated after the build.
  assert.doesNotThrow(() => upgrade.validateDisk(240_000 + 512 * 1024, 240_000, 1));
  assert.throws(() => upgrade.validateDisk(240_000 + 512 * 1024 - 1, 240_000, 1));
  for (const [available, installed] of [[NaN, 240_000], [1e9, 0], [1e9, NaN]]) assert.throws(() => upgrade.validateDisk(available, installed));
});
