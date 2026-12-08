// Serves the test pages. The same server answers on `localhost` and on
// `127.0.0.1`, which are two origins to a browser: a page embeds a frame from
// the other to be a frame of another origin.

const http = require('node:http');
const { pages, frames } = require('./pages');
const { passkeyPages } = require('./passkey-pages');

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
${body}
<script>
  // Every change made to the page once it is parsed, whoever makes it: the
  // test reads it to see that the content script changes nothing.
  window.__changes = [];
  new MutationObserver((records) => {
    for (const record of records) {
      window.__changes.push(record.type + ':' + (record.attributeName || '') + ':' + record.target.nodeName);
    }
  }).observe(document, { subtree: true, childList: true, attributes: true, characterData: true });
</script>`;

// Also takes the driver page's result for a test page: `POST /result?page=`,
// and counts the requests the test extension's background says it made to kpa:
// `GET /asked`. For a passkey sign-in, which the test extension's background
// answers itself, it records each request (`GET /passkey-asked?request=`, the
// request as JSON) and each one the background ended before answering
// (`GET /passkey-ended`); the pages that ask are served at `/passkey/<name>`.
function startServer() {
  const results = new Map();
  const waiting = new Map();
  let asked = 0;
  const passkeyRequests = [];
  let passkeysEnded = 0;
  const server = http.createServer((request, response) => {
    if (request.url === '/asked') {
      asked += 1;
      response.writeHead(204).end();
      return;
    }
    if (request.url.startsWith('/passkey-asked?request=')) {
      passkeyRequests.push(JSON.parse(decodeURIComponent(request.url.slice('/passkey-asked?request='.length))));
      response.writeHead(204).end();
      return;
    }
    if (request.url === '/passkey-ended') {
      passkeysEnded += 1;
      response.writeHead(204).end();
      return;
    }
    if (request.method === 'POST' && request.url.startsWith('/result?page=')) {
      const page = decodeURIComponent(request.url.slice('/result?page='.length));
      let body = '';
      request.on('data', (chunk) => { body += chunk; });
      request.on('end', () => {
        results.set(page, JSON.parse(body));
        (waiting.get(page) || (() => {}))();
        response.writeHead(204).end();
      });
      return;
    }
    // The path alone: a page can take parameters.
    const [, kind, name] = /^\/(page|frame|passkey)\/([a-z0-9-]+)(?:\.html)?$/.exec(request.url.split('?')[0]) || [];
    const bodies = {
      page: pages[name] && pages[name].body,
      frame: frames[name],
      passkey: passkeyPages[name] && passkeyPages[name].body,
    };
    const body = bodies[kind];
    const headers = kind === 'passkey' && passkeyPages[name] ? passkeyPages[name].headers : {};
    if (body === undefined) {
      response.writeHead(404).end();
      return;
    }
    // A frame named `slow-…` is served a second late, after the page that
    // embeds it has loaded.
    const delay = kind === 'frame' && name.startsWith('slow-') ? 1000 : 0;
    setTimeout(() => {
      response.writeHead(200, { 'content-type': 'text/html; charset=utf-8', ...headers }).end(layout(body));
    }, delay);
  });
  // The result the driver page posted for `page`, which is then forgotten, so
  // the same page can be run again in another browser.
  const result = (page, seconds = 15) => new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('the driver page posted nothing')), seconds * 1000);
    const done = () => {
      clearTimeout(timer);
      resolve(results.get(page));
      results.delete(page);
      waiting.delete(page);
    };
    if (results.has(page)) {
      done();
    } else {
      waiting.set(page, done);
    }
  });
  return new Promise((resolve) => {
    server.listen(0, () => resolve({
      server,
      port: server.address().port,
      result,
      asked: () => asked,
      passkeyRequests,
      passkeysEnded: () => passkeysEnded,
    }));
  });
}

module.exports = { startServer };
