// The end-to-end test asks kpa through its helper, `e2e/host-call.js`, which
// stands in for a browser at the host's stdin. A browser keeps stdin open until
// it has the answer, and the host gives up a request whose stdin has closed,
// so the helper must too: a helper that closes stdin right after its frame is
// answered only when kpa is quicker than the host's first look at stdin.

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { after, test } = require('node:test');

const HELPER = path.join(__dirname, 'e2e', 'host-call.js');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'host-call-'));
after(() => fs.rmSync(dir, { recursive: true, force: true }));

// A script that runs as `kpa-browser-host` does where it matters here: it reads
// a frame, takes 300 ms to answer, as kpa does while the user is asked, and
// stops without answering if stdin closes first.
function fakeHost(name, source) {
  const file = path.join(dir, name);
  fs.writeFileSync(file, `#!${process.execPath}\n${source}`, { mode: 0o755 });
  return file;
}

const SLOW_HOST = `
const chunks = [];
let timer = null;
process.stdin.on('data', (chunk) => {
  chunks.push(chunk);
  timer ??= setTimeout(() => {
    const request = Buffer.concat(chunks).subarray(4).toString();
    const body = Buffer.from(JSON.stringify({ v: 3, ok: true, echo: request }));
    const frame = Buffer.alloc(4 + body.length);
    frame.writeUInt32LE(body.length, 0);
    body.copy(frame, 4);
    process.stdout.write(frame);
  }, 300);
});
process.stdin.on('end', () => process.exit(0));
`;

function call(host, request) {
  return spawnSync(process.execPath, [HELPER, request], {
    env: { ...process.env, KPA_HOST: host },
    encoding: 'utf8',
  });
}

test('the helper keeps stdin open until the answer, which a host that gives up on a closed stdin needs', () => {
  const result = call(fakeHost('slow-host', SLOW_HOST), '{"v":3,"op":"logins"}');

  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout), { v: 3, ok: true, echo: '{"v":3,"op":"logins"}' });
});

test('a host that answers nothing is reported, with a failure', () => {
  const result = call(fakeHost('silent-host', 'process.exit(0);'), '{}');

  assert.equal(result.status, 1);
  assert.match(result.stderr, /the host answered nothing/);
  assert.equal(result.stdout, '');
});
