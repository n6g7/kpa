// The pages that ask to sign in with a passkey, served at `/passkey/<name>`.
// What a page does is the `do` parameter of its URL, and it reports what
// happened to the server under its `key` parameter (`POST /result?page=<key>`),
// as JSON.
//
// The test extension's background answers a sign-in itself (fake-kpa.js), with
// the request it was asked in the user handle, so that a page can report what
// reached kpa.

const BYTES = '(buffer) => Array.from(new Uint8Array(buffer))';
const TEXT = '(buffer) => new TextDecoder().decode(buffer)';

// The page's own first script says whether `get` was replaced already. What
// the page does next:
// - `object`: asks, and reports the credential it is given;
// - `frames`: embeds a frame of its own origin, one of another origin, and
//   one of its own origin inside the other, each of which asks;
// - `frame`: asks for its own host, and reports what became of it after a
//   while: a request the browser has can wait for the user;
// - `abort`: asks for a site the user never answers, aborts, and reports the
//   error;
// - `timeout`: asks for a site the user never answers, with the shortest
//   timeout a browser keeps, and reports the error;
// - `hold`: asks for a site the user never answers, and waits;
// - `busy`: asks for a site the user never answers, and a second later embeds a
//   frame of its own origin that asks;
// - `replaced`: nothing, until the test asks (`__isReplaced()`).
const PAGE = `<script>
    window.__first = !String(navigator.credentials.get).includes('[native code]');
    window.__isReplaced = () => !String(navigator.credentials.get).includes('[native code]');
  </script>
  <p>A page that asks for a passkey.</p>
  <script>
    const params = new URLSearchParams(location.search);
    const bytes = ${BYTES};
    const text = ${TEXT};
    const report = (value) => fetch('/result?page=' + encodeURIComponent(params.get('key')), {
      method: 'POST',
      mode: 'no-cors',
      body: JSON.stringify(value),
    });
    const ask = (site, signal, timeout = 60000) => navigator.credentials.get({
      publicKey: {
        challenge: new Uint8Array([1, 2, 3]),
        rpId: site,
        allowCredentials: [{ type: 'public-key', id: new Uint8Array([7, 8]), transports: ['usb'] }],
        timeout,
      },
      signal,
    });
    const describe = (credential) => ({
      first: window.__first,
      isCredential: credential instanceof PublicKeyCredential,
      isResponse: credential.response instanceof AuthenticatorAssertionResponse,
      tag: Object.prototype.toString.call(credential),
      responseTag: Object.prototype.toString.call(credential.response),
      id: credential.id,
      type: credential.type,
      attachment: credential.authenticatorAttachment,
      rawIdIsBuffer: credential.rawId instanceof ArrayBuffer,
      rawId: text(credential.rawId),
      clientData: JSON.parse(text(credential.response.clientDataJSON)),
      authenticatorDataLength: bytes(credential.response.authenticatorData).length,
      signature: text(credential.response.signature),
      userHandle: JSON.parse(text(credential.response.userHandle)),
      extensions: credential.getClientExtensionResults(),
      ownKeys: Object.keys(credential),
      json: credential.toJSON(),
      same: credential.rawId === credential.rawId,
    });
    const asked = (site) => ask(site).then(describe, (error) => ({ error: error.name }));

    const action = params.get('do');
    if (action === 'object') {
      asked(location.hostname).then(report);
    } else if (action === 'frames') {
      const base = location.origin;
      const other = location.origin.replace('localhost', 'other.localhost');
      for (const [name, src] of [
        ['same', base + '/passkey/page?do=frame&key=frame-same'],
        ['other', other + '/passkey/page?do=frame&key=frame-other'],
        ['nested', other + '/passkey/page?do=nest&key=frame-nested'],
      ]) {
        const frame = document.createElement('iframe');
        frame.src = src;
        document.body.append(frame);
      }
    } else if (action === 'nest') {
      // The origin of the page above, as a frame of another origin has it.
      const frame = document.createElement('iframe');
      frame.src = location.origin.replace('other.localhost', 'localhost') + '/passkey/page?do=frame&key=' + params.get('key') + '-inner';
      document.body.append(frame);
    } else if (action === 'frame') {
      // A frame asks for a site of its own, and says what became of it after a
      // while: a request the browser has can wait for the user.
      Promise.race([
        asked(location.hostname),
        new Promise((resolve) => setTimeout(() => resolve({ pending: true }), 4000)),
      ]).then((outcome) => report({ ...outcome, first: window.__first }));
    } else if (action === 'abort') {
      const controller = new AbortController();
      ask('hold', controller.signal).then(() => report({ error: 'none' }), (error) => report({ error: error.name }));
      setTimeout(() => controller.abort(), 500);
    } else if (action === 'timeout') {
      const asked = Date.now();
      ask('hold', undefined, 10000).then(
        () => report({ error: 'none' }),
        (error) => report({ error: error.name, seconds: Math.round((Date.now() - asked) / 1000) }),
      );
    } else if (action === 'hold') {
      ask('hold').then(() => report({ error: 'none' }), (error) => report({ error: error.name }));
    } else if (action === 'busy') {
      ask('hold').catch(() => {});
      setTimeout(() => {
        const frame = document.createElement('iframe');
        frame.src = '/passkey/page?do=frame&key=frame-busy';
        document.body.append(frame);
      }, 1000);
    }
  </script>`;

// Each page is served as it is with these headers, which are the ways a page
// says the browser's own `get` is not for it.
const passkeyPages = {
  'page': { body: PAGE },
  // A document of this site's origin whose own origin is opaque.
  'sandboxed': { body: PAGE, headers: { 'content-security-policy': 'sandbox allow-scripts' } },
  // A page whose permissions policy turns passkeys off.
  'no-policy': { body: PAGE, headers: { 'permissions-policy': 'publickey-credentials-get=()' } },
};

module.exports = { passkeyPages };
