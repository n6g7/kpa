// Sends one request to `kpa-browser-host` as a browser does, a native
// messaging frame on its stdin, and prints the answer. It is what the test
// uses to ask kpa from a place the browser isn't, such as a login outside the
// desktop, to see what kpa answers there.
//
//   KPA_HOST=<host binary> node host-call.js '<request as JSON>'

const { spawn } = require('node:child_process');

const body = Buffer.from(process.argv[2]);
const frame = Buffer.alloc(4 + body.length);
frame.writeUInt32LE(body.length, 0);
body.copy(frame, 4);

const host = spawn(process.env.KPA_HOST, [], { stdio: ['pipe', 'pipe', 'inherit'] });
const chunks = [];
host.stdout.on('data', (chunk) => chunks.push(chunk));
host.on('close', () => {
  const output = Buffer.concat(chunks);
  if (output.length < 4 || output.length < 4 + output.readUInt32LE(0)) {
    console.error('the host answered nothing');
    process.exit(1);
  }
  console.log(output.subarray(4, 4 + output.readUInt32LE(0)).toString());
});
host.stdin.write(frame);
host.stdin.end();
