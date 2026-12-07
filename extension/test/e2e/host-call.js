// Sends one request to `kpa-browser-host` as a browser does, a native
// messaging frame on its stdin, and prints the answer. It is what the test
// uses to ask kpa from a place the browser isn't, such as a login outside the
// desktop, to see what kpa answers there.
//
// Like a browser, it keeps the host's stdin open until the answer is there. A
// browser that closes it has given the request up, and the host then closes
// its connection to kpa and stops without answering, however quickly kpa
// would have.
//
//   KPA_HOST=<host binary> node host-call.js '<request as JSON>'

const { spawn } = require('node:child_process');

const body = Buffer.from(process.argv[2]);
const frame = Buffer.alloc(4 + body.length);
frame.writeUInt32LE(body.length, 0);
body.copy(frame, 4);

const host = spawn(process.env.KPA_HOST, [], { stdio: ['pipe', 'pipe', 'inherit'] });
// A host that exits before it has read the frame is reported below, as one
// that answered nothing.
host.stdin.on('error', () => {});

let output = Buffer.alloc(0);
let answered = false;
host.stdout.on('data', (chunk) => {
  output = Buffer.concat([output, chunk]);
  if (answered || output.length < 4 || output.length < 4 + output.readUInt32LE(0)) {
    return;
  }
  answered = true;
  console.log(output.subarray(4, 4 + output.readUInt32LE(0)).toString());
  // Now that the answer is in, the browser is done with the host.
  host.stdin.end();
});
host.on('close', () => {
  if (!answered) {
    console.error('the host answered nothing');
    process.exit(1);
  }
});
host.stdin.write(frame);
