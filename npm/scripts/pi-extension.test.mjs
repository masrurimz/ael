// Runs the pi extension (npm/pi-ael/ael.ts) against the real `ael` binary in $AEL_BIN, on a
// committed fixture repository in a temp folder. Only pi itself is a stub: `on`, `exec` and the
// context. Run: AEL_BIN=target/debug/ael node npm/scripts/pi-extension.test.mjs
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, test } from 'node:test';

import { createAelExtension } from '../pi-ael/ael.ts';

if (!process.env.AEL_BIN) throw new Error('Set AEL_BIN to an ael binary (cargo build --bin ael).');
const bin = resolve(process.env.AEL_BIN);

const CALLER = 'src/caller/index.ts';
const CLEAN = 'export const caller = true;\n';
const FORBIDDEN = "import { legacy } from '../legacy/index';\nexport const caller = legacy;\n";
const SPEC = `import ael
import ael.impl
import ael.ref

ael.Component("caller") {
    title = "Fixture", statement = "Independent caller."
    forbids = [ael.Forbid(ref.component("legacy")) {
        per = [ref.constraint("standalone")]
        reason = "Keep the caller independent."
    }]
}
ael.Component("legacy") { title = "Fixture", statement = "Legacy services." }
ael.Constraint("standalone") {
    category = "platform"
    title = "Fixture", statement = "Use standalone services."
    scope = [ref.component("caller")]
}
impl.Bind(ref.component("caller")) { code = [impl.glob("src/caller/**")] }
impl.Bind(ref.component("legacy")) { code = [impl.glob("src/legacy/**")] }
`;

const scratch = mkdtempSync(join(tmpdir(), 'pi-ael-extension-'));
after(() => rmSync(scratch, { recursive: true, force: true }));

const gitEnv = {
  ...process.env,
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_AUTHOR_NAME: 'AEL Test',
  GIT_AUTHOR_EMAIL: 'test@ael.dev',
  GIT_COMMITTER_NAME: 'AEL Test',
  GIT_COMMITTER_EMAIL: 'test@ael.dev',
};
// Hooks run in process (no daemon) and keep their session state outside the repository.
const aelEnv = { ...gitEnv, AEL_NO_DAEMON: '1', XDG_STATE_HOME: join(scratch, 'state') };
delete aelEnv.AEL_BASE;
delete aelEnv.AEL_ALLOW_SPEC_EDIT;

function write(root, rel, text) {
  mkdirSync(dirname(join(root, rel)), { recursive: true });
  writeFileSync(join(root, rel), text);
}

/** A committed fixture repository, with or without the spec the hooks need. */
function repository(name, { spec }) {
  const root = join(scratch, name);
  mkdirSync(root);
  execFileSync('git', ['init', '--quiet', root], { env: gitEnv });
  write(root, CALLER, CLEAN);
  write(root, 'src/legacy/index.ts', 'export const legacy = true;\n');
  if (spec) {
    write(root, '.ael/kcl.mod', '[package]\nname = "fixture"\nedition = "v0.13.3"\nversion = "0.1.0"\n\n'
      + '[dependencies]\nael = { path = ".gen/ael" }\npacks = { path = ".gen/packs" }\n');
    write(root, '.ael/.gitignore', '.gen/\n');
    write(root, '.ael/system.k', SPEC);
  }
  execFileSync('git', ['add', '-A'], { cwd: root, env: gitEnv });
  execFileSync('git', ['commit', '--quiet', '-m', 'fixture'], { cwd: root, env: gitEnv });
  return root;
}

const repo = repository('spec', { spec: true });

// pi.exec reports a process that cannot start as a failed run (exit 1, the error in stderr), and
// a process it killed at its timeout or on abort as `killed`. `timeoutCapMs` shortens the timeout.
const exec = (calls, timeoutCapMs = Infinity) => (command, args, options) => {
  calls.push({ command, args });
  const timeout = Math.min(options.timeout, timeoutCapMs);
  const { signal } = options;
  return new Promise((done) => {
    execFile(command, args, { cwd: options.cwd, timeout, signal, env: aelEnv }, (error, stdout, stderr) => {
      if (error === null) done({ stdout, stderr, code: 0, killed: false, truncated: false });
      else if (typeof error.code === 'number') done({ stdout, stderr, code: error.code, killed: false, truncated: false });
      else if (error.killed || signal?.aborted) done({ stdout, stderr, code: 143, killed: true, truncated: false });
      else done({ stdout, stderr: error.message, code: 1, killed: false, truncated: false });
    });
  });
};

/** Temporarily override process.env keys for the duration of `fn`. */
async function withEnv(overrides, fn) {
  const previous = new Map();
  for (const [key, value] of Object.entries(overrides)) {
    previous.set(key, process.env[key]);
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  try {
    return await fn();
  } finally {
    for (const [key, value] of previous.entries()) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
}

/** One loaded extension: its handlers, recorded exec calls, and notices. */
function load({ install = { bin }, session, cwd = repo, timeoutCapMs = Infinity, hasUI = true } = {}) {
  const handlers = new Map();
  const notices = [];
  const calls = [];
  const handler = (name, callback) => handlers.set(name, callback);
  createAelExtension(install)({ on: handler, exec: exec(calls, timeoutCapMs) });
  const ctx = {
    cwd,
    hasUI,
    ...(hasUI ? { ui: { notify: (message, level) => notices.push({ message, level }) } } : {}),
    sessionManager: { getSessionId: () => session },
  };
  const fire = (name, event) => handlers.get(name)?.({ type: name, ...event }, ctx);
  return { fire, notices, calls };
}

async function session(name, options = {}) {
  const pi = load({ session: name, ...options });
  await pi.fire('session_start', { reason: 'startup' });
  return pi;
}

async function start(pi) {
  const event = { messageType: 'user', prompt: 'go', systemPrompt: '', systemPromptOptions: { sections: {} } };
  await pi.fire('before_agent_start', event);
  return event.systemPromptOptions.sections;
}

function finalText(response) {
  assert.ok(response?.content, 'expected AEL text in the tool result');
  assert.deepEqual(response.content[0], { type: 'text', text: 'tool output' });
  return response.content.at(-1).text;
}

const result = (toolName, toolCallId, extra = {}) =>
  ({ toolName, toolCallId, input: {}, content: [{ type: 'text', text: 'tool output' }], isError: false, ...extra });

// As in pi: the run ends on an assistant message, so only an added entry makes it continuable.
const settle = { entries: [], continue: false, outcome: 'completed', context: { canContinue: false } };

test('default noMap keeps the system map out of clean sessions and seeds once', async () => {
  write(repo, CALLER, CLEAN);
  const pi = await session('default-clean');
  assert.equal((await start(pi)).ael_system_map, undefined);
  assert.equal(pi.calls.length, 1, 'session-start runs once to seed state');
  assert.ok(!pi.calls[0].args.includes('--include-map'));
  assert.equal((await start(pi)).ael_system_map, undefined);
  assert.equal(pi.calls.length, 1, 'follow-up runs reuse the seeded session');
  assert.deepEqual(pi.notices, []);
});

test('default session-start seeds pre-existing worktree errors so the first tool_result does not blame them', async () => {
  write(repo, CALLER, FORBIDDEN);
  const pi = await session('seed-preexisting');
  assert.equal((await start(pi)).ael_system_map, undefined);
  assert.equal(pi.notices.length, 1);
  assert.match(pi.notices[0].message, /1 pre-existing error/);
  assert.equal(
    await pi.fire('tool_result', result('write', 'w1')),
    undefined,
    "the pre-existing error is not reported as the agent's new error",
  );
  write(repo, CALLER, CLEAN);
  assert.match(
    finalText(await pi.fire('tool_result', result('edit', 'e1'))),
    /resolved arch\/forbidden-dep/,
  );
  write(repo, CALLER, CLEAN);
});

test('headless session-start surfaces baseline warnings in the system prompt', async () => {
  write(repo, CALLER, FORBIDDEN);
  const pi = load({ session: 'seed-headless', hasUI: false });
  await pi.fire('session_start', { reason: 'startup' });
  const sections = await start(pi);
  assert.match(sections.ael_system_map, /1 pre-existing error/);
  assert.equal(
    await pi.fire('tool_result', result('write', 'w1')),
    undefined,
    "the pre-existing error is not reported as the agent's new error",
  );
  write(repo, CALLER, CLEAN);
});

test('default noMap still catches new violations and blocks stop once', async () => {
  write(repo, CALLER, CLEAN);
  const pi = await session('default-check');
  await start(pi);
  assert.deepEqual(pi.notices, []);
  write(repo, CALLER, FORBIDDEN);
  const text = finalText(await pi.fire('tool_result', result('write', 'w1')));
  assert.match(text, /^ael check: 1 new error\./);
  assert.match(text, /arch\/forbidden-dep/);
  const blocked = await pi.fire('agent_before_settle', settle);
  assert.equal(blocked.continue, true);
  assert.match(blocked.entries.at(-1).content, /^ael check: 1 error remains\./);
  assert.equal(await pi.fire('agent_before_settle', settle), undefined);
  write(repo, CALLER, CLEAN);
});

test('the system map is fetched once per session and stays stable across follow-up runs', async () => {
  write(repo, CALLER, CLEAN);
  const pi = await session('map', { install: { bin, noMap: false } });
  const first = (await start(pi)).ael_system_map;
  assert.match(first, /# System map/);
  assert.equal(pi.calls.length, 1);

  const second = (await start(pi)).ael_system_map;
  assert.equal(second, first);
  assert.equal(pi.calls.length, 1, 'follow-up runs reuse the cached map without spawning ael');

  await pi.fire('session_shutdown', { reason: 'reload' });
  await pi.fire('session_start', { reason: 'reload' });
  const reloaded = (await start(pi)).ael_system_map;
  assert.equal(reloaded, first);
  assert.equal(pi.calls.length, 2, 'session reload clears the cached map');
  assert.deepEqual(pi.notices, []);
});

test('session_compact refreshes the system map and context on the next run, keeping prior map on failure', async () => {
  const ctxRepo = repository('compact-ctx', { spec: true });
  write(
    ctxRepo,
    '.ael/context.k',
    `import ael

ael.System {
    title = "Gorilla Mux"
    statement = "HTTP request router and URL matcher."
}

ael.Term {
    title = "Reverse routing"
    statement = "Building a concrete URL path from a named route."
    avoid = ["URL formatting"]
}
`,
  );
  execFileSync('git', ['add', '-A'], { cwd: ctxRepo, env: gitEnv });
  execFileSync('git', ['commit', '--quiet', '-m', 'add context'], { cwd: ctxRepo, env: gitEnv });

  const healthy = join(scratch, 'compact-healthy');
  const flaky = join(scratch, 'compact-flaky-ael');
  writeFileSync(flaky, `#!/bin/sh\n[ -e '${healthy}' ] && exec '${bin}' "$@"\necho unavailable >&2; exit 2\n`);
  chmodSync(flaky, 0o755);
  writeFileSync(healthy, '');

  const pi = await session('compact', { cwd: ctxRepo, install: { bin: flaky, noMap: false } });
  const before = (await start(pi)).ael_system_map;
  assert.match(before, /^# System map: Gorilla Mux\n\n## Context\n/);
  assert.match(before, /Reverse routing/);
  assert.equal(pi.calls.length, 1);

  // Compaction triggers a refresh on the next before_agent_start.
  await pi.fire('session_compact', {});
  const after = (await start(pi)).ael_system_map;
  assert.equal(after, before);
  assert.equal(pi.calls.length, 2, 'session_compact forces a fresh session-start fetch');

  // Without another compaction, follow-up runs stay cached.
  assert.equal((await start(pi)).ael_system_map, after);
  assert.equal(pi.calls.length, 2);

  // If refresh fails transiently after compaction, keep injecting the previous cached map.
  rmSync(healthy);
  await pi.fire('session_compact', {});
  const fallback = (await start(pi)).ael_system_map;
  assert.equal(fallback, after, 'transient refresh failure keeps prior cached map after compaction');
  assert.equal(pi.calls.length, 3);
  assert.equal(pi.notices.length, 1);
});

test('a write that adds a forbidden import gets the error in its tool result', async () => {
  write(repo, CALLER, CLEAN);
  const pi = await session('write');
  assert.equal(await pi.fire('tool_result', result('write', 'w1')), undefined);
  write(repo, CALLER, FORBIDDEN);
  const text = finalText(await pi.fire('tool_result', result('write', 'w2')));
  assert.match(text, /^ael check: 1 new error\./);
  assert.match(text, /arch\/forbidden-dep/);
  assert.equal(await pi.fire('tool_result', result('read', 'r1')), undefined, 'a read runs no check');

  write(repo, CALLER, CLEAN);
  assert.match(finalText(await pi.fire('tool_result', result('edit', 'e1'))), /resolved arch\/forbidden-dep/);
});

test('common mutating tools trigger checks, str_replace_editor view is skipped, and custom tools extend the set', async () => {
  for (const [index, [toolName, input]] of [
    ['apply_patch', {}],
    ['exec_command', {}],
    ['exec', {}],
    ['multiedit', {}],
    ['powershell', {}],
    ['str_replace_editor', { command: 'str_replace' }],
  ].entries()) {
    write(repo, CALLER, CLEAN);
    const pi = await session(`mutator-${index}`);
    write(repo, CALLER, FORBIDDEN);
    const text = finalText(await pi.fire('tool_result', result(toolName, `t-${index}`, { input })));
    assert.match(text, /arch\/forbidden-dep/, `${toolName} should run post-tool-use`);
  }

  write(repo, CALLER, FORBIDDEN);
  const editorPi = await session('str-replace-view');
  assert.equal(
    await editorPi.fire('tool_result', result('str_replace_editor', 'v1', { input: { command: 'view' } })),
    undefined,
    'str_replace_editor view is read-only',
  );
  assert.equal(editorPi.calls.length, 0);

  const optionPi = await session('custom-option', { install: { bin, mutatingTools: ['custom_patch'] } });
  assert.match(
    finalText(await optionPi.fire('tool_result', result('custom_patch', 'c1'))),
    /arch\/forbidden-dep/,
  );

  await withEnv({ AEL_PI_MUTATING_TOOLS: ' custom_env_tool , another_tool ' }, async () => {
    const envPi = await session('custom-env');
    assert.match(
      finalText(await envPi.fire('tool_result', result('custom_env_tool', 'e1'))),
      /arch\/forbidden-dep/,
    );
  });

  write(repo, CALLER, CLEAN);
});

test('a codemode script gets one check in its own result, not in its nested calls', async () => {
  write(repo, CALLER, CLEAN);
  const pi = await session('codemode');
  write(repo, CALLER, FORBIDDEN);
  const nested = { parentToolCallId: 'script' };
  assert.equal(await pi.fire('tool_result', result('apply_patch', 'script/1', nested)), undefined);
  assert.match(finalText(await pi.fire('tool_result', result('codemode', 'script'))), /arch\/forbidden-dep/);
  write(repo, CALLER, CLEAN);
});

test('open errors continue the run once, then only notify until the next run', async () => {
  write(repo, CALLER, CLEAN);
  const pi = await session('stop');
  await start(pi);
  write(repo, CALLER, FORBIDDEN);
  const blocked = await pi.fire('agent_before_settle', settle);
  assert.equal(blocked.continue, true);
  assert.equal(blocked.entries.at(-1).type, 'custom_message');
  assert.match(blocked.entries.at(-1).content, /^ael check: 1 error remains\./);

  assert.equal(await pi.fire('agent_before_settle', settle), undefined);
  assert.equal(pi.notices.length, 1);
  assert.match(pi.notices[0].message, /not blocking again/);

  await start(pi);
  assert.equal((await pi.fire('agent_before_settle', settle)).continue, true, 'a new run blocks again');
  write(repo, CALLER, CLEAN);
});

test('a hook that cannot run fails open with one warning, keeps a cached map, and warns again after recovery', async () => {
  const missing = load({ install: { bin: join(scratch, 'missing-ael'), noMap: false }, session: 'broken' });
  await missing.fire('session_start', { reason: 'startup' });
  assert.equal((await start(missing)).ael_system_map, undefined);
  assert.equal(await missing.fire('tool_result', result('write', 'w1')), undefined);
  assert.equal(await missing.fire('agent_before_settle', settle), undefined);
  assert.equal(missing.notices.length, 1);
  assert.equal(missing.notices[0].level, 'warning');

  write(repo, CALLER, CLEAN);
  const healthy = join(scratch, 'healthy');
  const flaky = join(scratch, 'flaky-ael');
  writeFileSync(flaky, `#!/bin/sh\n[ -e '${healthy}' ] && exec '${bin}' "$@"\necho broken >&2; exit 3\n`);
  chmodSync(flaky, 0o755);
  const recovering = await session('flaky', { install: { bin: flaky, noMap: false } });
  assert.equal((await start(recovering)).ael_system_map, undefined);
  assert.equal(recovering.notices.length, 1, 'one warning while the hook stays broken');
  writeFileSync(healthy, '');
  const map = (await start(recovering)).ael_system_map;
  assert.match(map, /# System map/, 'a transient startup failure retries on the next run');
  rmSync(healthy);
  assert.equal((await start(recovering)).ael_system_map, map, 'a later outage keeps the cached system map stable');
  assert.equal(await recovering.fire('tool_result', result('write', 'w1')), undefined);
  assert.equal(recovering.notices.length, 2, 'a new failure after a success warns again');
  assert.match(recovering.notices[1].message, /exited 3: broken$/);
});

test('a hook that does not finish in time fails open', async () => {
  const slow = join(scratch, 'slow-ael');
  writeFileSync(slow, '#!/bin/sh\nexec sleep 5\n');
  chmodSync(slow, 0o755);
  const pi = await session('slow', { install: { bin: slow }, timeoutCapMs: 200 });
  assert.equal(await pi.fire('tool_result', result('edit', 'e1')), undefined);
  assert.equal(pi.notices.length, 1);
  assert.match(pi.notices[0].message, /hook pi post-tool-use` did not finish$/);
});

test('AEL_PI_DISABLE and AEL_PI_NO_MAP opt subagents out cleanly', async () => {
  write(repo, CALLER, CLEAN);

  await withEnv({ AEL_PI_DISABLE: '1' }, async () => {
    write(repo, CALLER, FORBIDDEN);
    const disabled = await session('disabled-env');
    assert.equal((await start(disabled)).ael_system_map, undefined);
    assert.equal(await disabled.fire('tool_result', result('write', 'w1')), undefined);
    assert.equal(await disabled.fire('agent_before_settle', settle), undefined);
    assert.equal(disabled.calls.length, 0);
    assert.deepEqual(disabled.notices, []);
  });

  write(repo, CALLER, CLEAN);
  await withEnv({ AEL_PI_DISABLE: '0', AEL_PI_NO_MAP: 'false' }, async () => {
    const active = await session('falsy-env');
    assert.match((await start(active)).ael_system_map, /# System map/);
    assert.ok(active.calls[0].args.includes('--include-map'));
  });

  write(repo, CALLER, CLEAN);
  await withEnv({ AEL_PI_NO_MAP: '1' }, async () => {
    const noMap = await session('no-map-env');
    assert.equal((await start(noMap)).ael_system_map, undefined);
    assert.equal(noMap.calls.length, 1, 'no-map still seeds session state once');
    assert.ok(!noMap.calls[0].args.includes('--include-map'));
    write(repo, CALLER, FORBIDDEN);
    assert.match(finalText(await noMap.fire('tool_result', result('write', 'w1'))), /arch\/forbidden-dep/);
    assert.equal((await noMap.fire('agent_before_settle', settle)).continue, true);
    assert.equal(await noMap.fire('agent_before_settle', settle), undefined);
    await start(noMap);
    assert.equal((await noMap.fire('agent_before_settle', settle)).continue, true, 'before_agent_start still resets stopHookActive');
  });

  write(repo, CALLER, CLEAN);
  const optDisabled = await session('disabled-opt', { install: { bin, disable: true } });
  assert.equal((await start(optDisabled)).ael_system_map, undefined);
  assert.equal(optDisabled.calls.length, 0);

  write(repo, CALLER, CLEAN);
  const optNoMap = await session('no-map-opt', { install: { bin, noMap: true } });
  assert.equal((await start(optNoMap)).ael_system_map, undefined);
  assert.equal(optNoMap.calls.length, 1);
  assert.ok(!optNoMap.calls[0].args.includes('--include-map'));
  write(repo, CALLER, FORBIDDEN);
  assert.match(finalText(await optNoMap.fire('tool_result', result('write', 'w1'))), /arch\/forbidden-dep/);

  write(repo, CALLER, CLEAN);
});

test('a second instance in the same session stays silent until the first one shuts down', async () => {
  write(repo, CALLER, FORBIDDEN);
  const first = await session('twice', { install: { bin, noMap: false } });
  const second = await session('twice', { install: { bin, noMap: false } });
  assert.match(finalText(await first.fire('tool_result', result('write', 'w1'))), /arch\/forbidden-dep/);
  assert.equal(await second.fire('tool_result', result('write', 'w2')), undefined);
  assert.equal((await start(second)).ael_system_map, undefined);

  await first.fire('session_shutdown', { reason: 'reload' });
  await second.fire('session_start', { reason: 'reload' });
  assert.match((await start(second)).ael_system_map, /# System map/);
  write(repo, CALLER, CLEAN);
});

test('starting a new session on the same instance releases ownership of the previous session', async () => {
  write(repo, CALLER, CLEAN);
  let activeSession = 'session-a';
  const handlers = new Map();
  const calls = [];
  createAelExtension({ bin, noMap: false })({
    on: (name, cb) => handlers.set(name, cb),
    exec: exec(calls),
  });
  const ctx = {
    cwd: repo,
    hasUI: true,
    ui: { notify: () => {} },
    sessionManager: { getSessionId: () => activeSession },
  };
  await handlers.get('session_start')?.({ type: 'session_start', reason: 'startup' }, ctx);
  activeSession = 'session-b';
  await handlers.get('session_start')?.({ type: 'session_start', reason: 'new' }, ctx);

  // Another instance can now own session-a since the first instance moved on without session_shutdown.
  const successor = await session('session-a', { install: { bin, noMap: false } });
  assert.match((await start(successor)).ael_system_map, /# System map/);
  await handlers.get('session_shutdown')?.({ type: 'session_shutdown', reason: 'quit' }, ctx);
});

test('a repository without a committed spec gets nothing and caches the miss per session', async () => {
  const plain = repository('plain', { spec: false });
  const pi = await session('plain', { cwd: plain });
  assert.equal((await start(pi)).ael_system_map, undefined);
  assert.equal((await start(pi)).ael_system_map, undefined);
  assert.equal(pi.calls.length, 1, 'non-AEL repos do not respawn session-start on follow-up runs');
  write(plain, CALLER, FORBIDDEN);
  assert.equal(await pi.fire('tool_result', result('write', 'w1')), undefined);
  assert.equal(await pi.fire('agent_before_settle', settle), undefined);
  assert.deepEqual(pi.notices, []);
});

test('release staging ships the extension as its own package', () => {
  const work = join(scratch, 'staging');
  const binaries = join(work, 'binaries');
  for (const [target, bin] of [
    ['aarch64-apple-darwin', 'ael'],
    ['x86_64-apple-darwin', 'ael'],
    ['x86_64-unknown-linux-gnu', 'ael'],
    ['aarch64-unknown-linux-gnu', 'ael'],
    ['x86_64-pc-windows-msvc', 'ael.exe'],
  ]) {
    write(binaries, `${target}/${bin}`, '#!/bin/sh\n');
  }
  const stage = fileURLToPath(new URL('./stage-packages.mjs', import.meta.url));
  execFileSync(process.execPath, [stage, '--version', '1.2.3', '--binaries-dir', binaries], { cwd: work });
  const dir = join(work, 'dist', 'npm', 'pi-ael');
  const manifest = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
  assert.equal(manifest.name, '@0xff-ai/pi-ael');
  assert.equal(manifest.version, '1.2.3');
  assert.equal(manifest.peerDependencies?.['@earendil-works/pi-coding-agent'], '*');
  for (const entry of manifest.pi.extensions) {
    assert.ok(existsSync(join(dir, entry)), `pi.extensions entry ${entry} is not staged`);
  }
  assert.ok(manifest.files.includes('README.md'), `files: ${manifest.files}`);
});
