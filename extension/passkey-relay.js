// The relay: it carries a page's request to sign in with a passkey from the
// page script (passkey-page.js, in the page's own world) to the background, and
// the answer back. It runs in the extension's isolated world, at
// `document_start` in every frame, for a user who has turned on passkeys in the
// settings page (docs/browser.md § 6.1). It reads and changes nothing in the
// page.
//
// A request is one connection to the background, held until the answer comes:
// when the page ends its request, or the page goes, the connection closes, and
// the background closes the request's native messaging connection, which ends
// kpa's prompt. It holds one request at a time: a request that comes while it
// has one is not taken, and the page script leaves it to the browser. So is
// every request that is not in the form the page script sends.
//
// The page can see and send the events the two talk through. It can ask for
// nothing by them that a call of its own to `navigator.credentials.get` doesn't:
// the background reads the origin from the browser, never from here, and what
// the page is given is the assertion kpa signed and nothing else of kpa's answer
// (the five values, a refusal, or that the browser is to take the request).
//
// The background tells it `{type: 'stop-passkeys'}` when passkeys are turned
// off: it ends its request and takes no more, so that the requests of the page
// that is open are the browser's from then on.
(() => {
  if (globalThis.kpaPasskeyRelay) {
    return;
  }

  // The events the relay and the page script talk through, each with its data
  // as JSON text.
  const REQUEST = 'kpa-passkey-request';
  const CANCEL = 'kpa-passkey-cancel';
  const ANSWER = 'kpa-passkey-answer';

  // What an assertion is made of, as kpa names it.
  const ASSERTION = ['credential_id', 'client_data', 'authenticator_data', 'signature', 'user_handle'];

  // The request being asked, if any: its id, as the page script numbered it,
  // and the connection to the background.
  let current = null;

  // What the page script is told of kpa's answer: a signed assertion, a
  // refusal, or nothing, which is for the browser to answer.
  function outcomeOf(answer) {
    if (answer && answer.ok === true && ASSERTION.every((name) => typeof answer[name] === 'string')) {
      return {
        outcome: 'signed',
        assertion: Object.fromEntries(ASSERTION.map((name) => [name, answer[name]])),
      };
    }
    if (answer && answer.ok === false && answer.error === 'refused') {
      return { outcome: 'refused' };
    }
    return { outcome: 'browser' };
  }

  function tell(id, outcome) {
    window.dispatchEvent(new CustomEvent(ANSWER, { detail: JSON.stringify({ id, ...outcome }) }));
  }

  // Ends the request with this answer, to the page script. Does nothing for a
  // request that has ended already.
  function answer(request, outcome) {
    if (current !== request) {
      return;
    }
    current = null;
    request.port.disconnect();
    tell(request.id, outcome);
  }

  const isBase64url = (text) => typeof text === 'string' && /^[A-Za-z0-9_-]*$/.test(text);

  // What the page script sent, if it is in its form, else null.
  function parse(detail) {
    let sent;
    try {
      sent = JSON.parse(detail);
    } catch (e) {
      return null;
    }
    if (sent === null || typeof sent !== 'object' || !Number.isSafeInteger(sent.id)) {
      return null;
    }
    const { id, challenge, allow, rpId } = sent;
    if (!isBase64url(challenge) || !Array.isArray(allow) || !allow.every(isBase64url)
      || (rpId !== undefined && typeof rpId !== 'string')) {
      return null;
    }
    return { id, message: { type: 'sign-in', challenge, allow, ...(rpId !== undefined && { rpId }) } };
  }

  function onRequest(event) {
    if (current !== null) {
      return;
    }
    const sent = parse(event.detail);
    if (sent === null) {
      return;
    }
    let port;
    try {
      port = chrome.runtime.connect({ name: 'passkey' });
      port.postMessage(sent.message);
    } catch (e) {
      // The extension was reloaded or removed, or the background can't be
      // reached: the request is the browser's.
      try {
        port.disconnect();
      } catch (ignored) {
        // There was no connection to close.
      }
      return;
    }
    const request = { id: sent.id, port };
    current = request;
    port.onMessage.addListener((reply) => answer(request, outcomeOf(reply)));
    port.onDisconnect.addListener(() => answer(request, { outcome: 'browser' }));
    // Taking the event is the page script's word that the request is ours.
    event.preventDefault();
  }

  // The page ends its request: nothing is told back.
  function onCancel(event) {
    let sent;
    try {
      sent = JSON.parse(event.detail);
    } catch (e) {
      return;
    }
    if (current !== null && sent && sent.id === current.id) {
      const { port } = current;
      current = null;
      port.disconnect();
    }
  }

  function onMessage(message, sender) {
    if (sender.id === chrome.runtime.id && message && message.type === 'stop-passkeys') {
      stop();
    }
    return false;
  }

  function stop() {
    window.removeEventListener(REQUEST, onRequest);
    window.removeEventListener(CANCEL, onCancel);
    if (current !== null) {
      answer(current, { outcome: 'browser' });
    }
    try {
      chrome.runtime.onMessage.removeListener(onMessage);
    } catch (e) {
      // Nothing to remove it from once the extension is gone.
    }
    delete globalThis.kpaPasskeyRelay;
  }

  try {
    globalThis.kpaPasskeyRelay = { stop };
    window.addEventListener(REQUEST, onRequest);
    window.addEventListener(CANCEL, onCancel);
    chrome.runtime.onMessage.addListener(onMessage);
  } catch (e) {
    stop();
  }
})();
