// Serves the test pages. It answers on every name the machine has for itself,
// so `shop.localhost`, `work.localhost` and `127.0.0.1` are three origins to a browser.
// It also takes the result of a message the driver page sent
// (`POST /result?page=<id>`) and the events a watched frame reports
// (`POST /event?frame=<field>:<event>`).

const http = require('node:http');
const { pages, frames } = require('./pages');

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

function startServer() {
  const results = new Map();
  const waiting = new Map();
  const events = [];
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
    const [, kind, name] = /^\/(page|frame)\/([a-z0-9-]+)(?:\.html)?$/.exec(request.url) || [];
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
    server.listen(0, () => resolve({ server, port: server.address().port, result, events }));
  });
}

module.exports = { startServer };
