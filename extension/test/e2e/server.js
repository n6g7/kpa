// Serves the test pages. It answers on every name the machine has for itself,
// so `shop.localhost`, `work.localhost` and `127.0.0.1` are three origins to a browser.
// It also takes the result of a message the driver page sent
// (`POST /result?page=<id>`) and the events a watched frame reports
// (`POST /event?frame=<field>:<event>`).
//
// And it is a site that signs users in with passkeys: `POST /passkey/challenge`
// issues a challenge, and `POST /passkey/verify` checks the assertion a page
// made of it against the passkey the site holds for the host it was asked on
// (`passkeys`, by host; `hold` adds one). Each verdict is kept, in order, in
// `verdicts`.

const crypto = require('node:crypto');
const http = require('node:http');
const { pages, frames } = require('./pages');
const { verifyAssertion } = require('./passkeys');

// Every page lays out the same in every browser: fixed-size fields and a
// font the test environment pins.
const layout = (body) => `<!doctype html>
<meta charset="utf-8">
<style>
  body { margin: 8px; font: 14px "DejaVu Sans", sans-serif; }
  form { margin: 8px 0; }
  input { display: block; width: 200px; height: 24px; margin: 4px 0; box-sizing: border-box; }
  button { display: block; height: 24px; }
</style>
${body}`;

function startServer({ passkeys = {} } = {}) {
  const results = new Map();
  const waiting = new Map();
  const events = [];
  const held = new Map(Object.entries(passkeys));
  const issued = new Map();
  let challenges = 0;
  const verdicts = [];
  const server = http.createServer((request, response) => {
    if (request.method === 'POST' && request.url.startsWith('/result?page=')) {
      const id = decodeURIComponent(request.url.slice('/result?page='.length));
      let body = '';
      request.on('data', (chunk) => { body += chunk; });
      request.on('end', () => {
        results.set(id, JSON.parse(body));
        (waiting.get(id) || (() => {}))();
        response.writeHead(204).end();
      });
      return;
    }
    if (request.method === 'POST' && request.url.startsWith('/event?frame=')) {
      events.push(decodeURIComponent(request.url.slice('/event?frame='.length)));
      response.writeHead(204).end();
      return;
    }
    if (request.method === 'POST' && request.url === '/passkey/challenge') {
      const challenge = crypto.randomBytes(32).toString('base64url');
      const id = String(++challenges);
      issued.set(id, challenge);
      response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ id, challenge }));
      return;
    }
    if (request.method === 'POST' && request.url === '/passkey/verify') {
      let body = '';
      request.on('data', (chunk) => { body += chunk; });
      request.on('end', () => {
        const assertion = JSON.parse(body);
        const host = request.headers.host.split(':')[0];
        const passkey = held.get(host);
        const challenge = issued.get(assertion.id);
        issued.delete(assertion.id);
        let verdict;
        try {
          verdict = !passkey || challenge === undefined
            ? { ok: false, why: 'no passkey held for the host, or no such challenge' }
            : verifyAssertion({ assertion, challenge, origin: `http://${request.headers.host}`, rpId: host, passkey });
        } catch (error) {
          verdict = { ok: false, why: String(error) };
        }
        verdicts.push({ host, ...verdict });
        response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(verdict));
      });
      return;
    }
    // The path alone: a page can take parameters.
    const [, kind, name] = /^\/(page|frame)\/([a-z0-9-]+)(?:\.html)?$/.exec(request.url.split('?')[0]) || [];
    const body = kind === 'page' ? pages[name] : frames[name];
    if (body === undefined) {
      response.writeHead(404).end();
      return;
    }
    response.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end(layout(body));
  });
  // The result the driver page posted for message `id`.
  const result = (id, seconds = 120) => new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('the driver page posted nothing')), seconds * 1000);
    const done = () => {
      clearTimeout(timer);
      resolve(results.get(id));
      results.delete(id);
      waiting.delete(id);
    };
    if (results.has(id)) {
      done();
    } else {
      waiting.set(id, done);
    }
  });
  return new Promise((resolve) => {
    server.listen(0, () => resolve({
      server,
      port: server.address().port,
      result,
      events,
      verdicts,
      // The site now holds this passkey for `host`.
      hold: (host, passkey) => held.set(host, passkey),
    }));
  });
}

module.exports = { startServer };
