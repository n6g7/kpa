// Part of the test extension only; it is not in the trees that ship. The test
// has no kpa and no host, so this stands in for them where a page asks to sign
// in with a passkey: it is put before the shipped background, and answers a
// `passkey_sign_in` request on the native messaging connection the background
// opens for it, as kpa would answer a signed assertion. Every other request
// goes to the browser's own `connectNative`, to find no host.
//
// The answer carries the request it was asked, as JSON, in the user handle, so
// that the page can report what reached kpa. A request for the site `hold` is
// never answered: it is the user still deciding, and so is one that accepts the
// credential `hold` (a page that waits can't ask for a site the browser would
// refuse its own request for). A request that accepts the credential `deny` is
// answered `refused`, as a user's Deny is. It tells the server at BASE of each
// request (`/passkey-asked`) and of each held request whose connection the
// background closes (`/passkey-ended`). An answer waits until the server has
// heard of its request, so a page's result never gets there before it.
(() => {
  const BASE = '__BASE__';
  const connect = chrome.runtime.connectNative.bind(chrome.runtime);
  const base64url = (text) => btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const note = (path) => fetch(BASE + path, { mode: 'no-cors' }).catch(() => {});
  const accepts = (request, credential) => request.allow.includes(base64url(credential));

  const assertionFor = (request) => ({
    v: 3,
    ok: true,
    credential_id: base64url('the credential'),
    client_data: base64url(JSON.stringify({
      type: 'webauthn.get',
      challenge: request.challenge,
      origin: request.origin,
      crossOrigin: false,
    })),
    authenticator_data: base64url('0123456789012345678901234567890123456'),
    signature: base64url('the signature'),
    user_handle: base64url(JSON.stringify(request)),
  });

  chrome.runtime.connectNative = (name) => {
    const messageListeners = [];
    const disconnectListeners = [];
    let real = null;
    let held = false;
    let closed = false;
    const port = {
      name,
      onMessage: { addListener: (fn) => messageListeners.push(fn) },
      onDisconnect: { addListener: (fn) => disconnectListeners.push(fn) },
      get error() {
        return real ? real.error : null;
      },
      postMessage(request) {
        if (request.op !== 'passkey_sign_in') {
          real = connect(name);
          real.onMessage.addListener((message) => messageListeners.forEach((fn) => fn(message)));
          real.onDisconnect.addListener(() => disconnectListeners.forEach((fn) => fn(port)));
          real.postMessage(request);
          return;
        }
        const noted = note(`/passkey-asked?request=${encodeURIComponent(JSON.stringify(request))}`);
        if (request.site === 'hold' || accepts(request, 'hold')) {
          held = true;
          return;
        }
        const answer = accepts(request, 'deny') ? { v: 3, ok: false, error: 'refused' } : assertionFor(request);
        noted.then(() => {
          if (!closed) {
            messageListeners.forEach((fn) => fn(answer));
          }
        });
      },
      disconnect() {
        closed = true;
        if (real) {
          real.disconnect();
        } else if (held) {
          held = false;
          note('/passkey-ended');
        }
      },
    };
    return port;
  };
})();
