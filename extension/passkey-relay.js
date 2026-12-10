// The relay: it carries a page's request to sign in with a passkey from the
// page script (passkey-page.js, in the page's own world) to the background, and
// the answer back. It runs in the extension's isolated world, at
// `document_start` in every frame, for a user who has turned on passkeys in the
// settings page (docs/browser.md § 6.5). It reads and changes nothing in the
// page.
//
// It is also where it is decided whether a document may ask kpa at all, since
// the page can't reach this world: a request that comes from a document the
// browser would refuse its own `get` (an opaque origin, as a sandboxed document
// has, a frame with an ancestor of another origin, a page whose permissions
// policy turns the feature off, a context that isn't secure), or that is longer
// than kpa takes, is not taken, and the page script leaves it to the browser.
//
// A request is one connection to the background, held until the answer comes:
// when the page ends its request, or the page goes (it is navigated away from,
// which a page the browser keeps for its Back button doesn't survive), the
// connection closes, and the background closes the request's native messaging
// connection, which ends kpa's prompt. It holds one request at a time: a
// request that comes while it has one is not taken either, except that a
// request from a site's button takes the place of one from a page that waits.
//
// A request from a page that waits for a passkey (`waiting`) is held here, with
// no connection and so nothing at the background, the host or kpa, until its
// document is in front: `document.visibilityState` is `visible` and
// `document.hasFocus()` is true, read in this world, which the page's own
// overrides of them don't reach, at the request and at each `visibilitychange`
// and `focus` the browser itself sends (a script's are ignored, and what is read
// is the state, never the event). Once sent, kpa's own prompt takes the focus
// and nothing watches it again. A document is answered one such request: once
// kpa has answered one, whatever the answer, a `Deny` among them, none is asked
// again until the page is loaded again. A request that ends before kpa answers,
// because the page ended it, the browser aborted it (as Firefox does the first
// of two) or the page went, leaves the turn to the next, and so does a reply
// that says kpa wasn't asked or couldn't be reached: the tab had a request under
// way (`busy`), the browser couldn't start the host or the host found no kpa
// (`host_unavailable`, `daemon_unreachable`), or the tab isn't showing a page the
// extension serves (`unsupported_page`). And the page is told
// nothing of kpa's answer to it but an assertion, so that it learns nothing from
// a request it didn't click for.
//
// The page can see and send the events the two talk through. It can ask for
// nothing by them that a call of its own to `navigator.credentials.get` doesn't:
// the background reads the origin from the browser, never from here, and what
// the page is given is the assertion kpa signed and nothing else of kpa's answer
// (the five values, for a request that waits; for a button's also a refusal, or
// that the browser is to take the request).
//
// The background tells it `{type: 'stop-passkeys'}` when passkeys are turned
// off: it ends its request and takes no more, so that the requests of the page
// that is open are the browser's from then on.
(() => {
  // The events the relay and the page script talk through, each with its data
  // as JSON text.
  const REQUEST = 'kpa-passkey-request';
  const CANCEL = 'kpa-passkey-cancel';
  const ANSWER = 'kpa-passkey-answer';

  // What an assertion is made of, as kpa names it.
  const ASSERTION = ['credential_id', 'client_data', 'authenticator_data', 'signature', 'user_handle'];

  // The most of base64url and of the site's id a request carries: kpa takes a
  // request of 64 KiB at most, whole, and refuses a longer one.
  const MAX_SENT = 48 * 1024;

  // The request being asked, if any: its id, as the page script numbered it,
  // whether the page waits for a passkey, the connection to the background once
  // there is one, and what takes the hold of a request that is waiting for its
  // page to be in front off.
  let current = null;

  // Whether kpa has answered a request that waits from this document.
  let answeredWaiting = false;

  // The replies that say kpa wasn't asked, or couldn't be reached, and so leave a
  // request that waits its turn. Every other reply is an answer: kpa's, or the
  // host's or the extension's saying what kpa would.
  const NOT_ASKED = ['busy', 'unsupported_page', 'host_unavailable', 'daemon_unreachable'];

  const isAnswer = (reply) => Boolean(reply) && (reply.ok === true
    || (reply.ok === false && typeof reply.error === 'string' && !NOT_ASKED.includes(reply.error)));

  // Whether this document may ask kpa for a sign-in: the browser's own `get`
  // would serve it, which is what the page script's request stands in for.
  function mayAsk() {
    try {
      if (!window.isSecureContext) {
        return false;
      }
      // The URL's origin is not the document's when the document is sandboxed:
      // its own origin is opaque, and `window.origin` says so.
      const { origin } = window.location;
      if (window.origin !== origin) {
        return false;
      }
      // Every window above this one is of the same origin: reading another
      // origin's `location` throws.
      for (let frame = window; frame !== frame.parent;) {
        frame = frame.parent;
        if (frame.location.origin !== origin) {
          return false;
        }
      }
      const policy = document.permissionsPolicy || document.featurePolicy;
      return !policy || policy.allowsFeature('publickey-credentials-get');
    } catch (e) {
      return false;
    }
  }

  // Whether a request that comes may begin: one at a time, a site's button's
  // request taking the place of one that waits, and no request that waits once
  // kpa has answered one for the document.
  function mayBegin(under, answered, waiting) {
    if (waiting && answered) {
      return false;
    }
    return under === null || (under.waiting && !waiting);
  }

  // Whether the document is in front of the user.
  const inFront = () => document.visibilityState === 'visible' && document.hasFocus();

  // Calls `send` now if the document is in front, and else at the first
  // `visibilitychange` or `focus` from the browser after which it is. Returns
  // what takes the wait off.
  function whenInFront(send) {
    if (inFront()) {
      send();
      return () => {};
    }
    function unhook() {
      document.removeEventListener('visibilitychange', wake);
      window.removeEventListener('focus', wake);
    }
    function wake(event) {
      if (event.isTrusted && inFront()) {
        unhook();
        send();
      }
    }
    document.addEventListener('visibilitychange', wake);
    window.addEventListener('focus', wake);
    return unhook;
  }

  // What the page script is told of kpa's answer: a signed assertion, a
  // refusal, or nothing, which is for the browser to answer.
  function outcomeOf(reply) {
    if (reply && reply.ok === true && ASSERTION.every((name) => typeof reply[name] === 'string')) {
      return {
        outcome: 'signed',
        assertion: Object.fromEntries(ASSERTION.map((name) => [name, reply[name]])),
      };
    }
    if (reply && reply.ok === false && reply.error === 'refused') {
      return { outcome: 'refused' };
    }
    return { outcome: 'browser' };
  }

  // Ends the request: it is no longer being asked, whether it was waiting for
  // its page to be in front or at kpa, where its connection closes.
  function end(request) {
    if (current === request) {
      current = null;
    }
    if (request.unhook !== null) {
      request.unhook();
    }
    if (request.port !== null) {
      request.port.disconnect();
    }
  }

  // Ends the request with this outcome, told to the page script. Does nothing
  // for a request that has ended already. A page that waits is told nothing but
  // an assertion.
  function answer(request, outcome) {
    if (current !== request) {
      return;
    }
    end(request);
    if (request.waiting && outcome.outcome !== 'signed') {
      return;
    }
    window.dispatchEvent(new CustomEvent(ANSWER, { detail: JSON.stringify({ id: request.id, ...outcome }) }));
  }

  const isBase64url = (text) => typeof text === 'string' && /^[A-Za-z0-9_-]*$/.test(text);

  // What the page script sent, if it is in its form and not too long, else null.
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
    const { id, challenge, allow, rpId, waiting } = sent;
    if (!isBase64url(challenge) || !Array.isArray(allow) || !allow.every(isBase64url)
      || (rpId !== undefined && typeof rpId !== 'string')
      || (waiting !== undefined && typeof waiting !== 'boolean')) {
      return null;
    }
    const length = challenge.length + allow.reduce((sum, each) => sum + each.length, 0)
      + (rpId === undefined ? 0 : rpId.length);
    if (length > MAX_SENT) {
      return null;
    }
    return {
      id,
      waiting: waiting === true,
      message: { challenge, allow, ...(rpId !== undefined && { rpId }), ...(waiting === true && { waiting }) },
    };
  }

  // Opens the request's connection to the background and sends it the message.
  // False if that can't be done.
  function send(request, message) {
    let port;
    try {
      port = chrome.runtime.connect({ name: 'passkey' });
      port.postMessage(message);
    } catch (e) {
      // The extension was reloaded or removed, or the background can't be
      // reached.
      try {
        port.disconnect();
      } catch (ignored) {
        // There was no connection to close.
      }
      return false;
    }
    request.port = port;
    port.onMessage.addListener((reply) => {
      if (request.waiting && current === request && isAnswer(reply)) {
        answeredWaiting = true;
      }
      answer(request, outcomeOf(reply));
    });
    port.onDisconnect.addListener(() => answer(request, { outcome: 'browser' }));
    return true;
  }

  function onRequest(event) {
    if (!mayAsk()) {
      return;
    }
    const sent = parse(event.detail);
    if (sent === null || !mayBegin(current, answeredWaiting, sent.waiting)) {
      return;
    }
    if (current !== null) {
      end(current);
    }
    const request = { id: sent.id, waiting: sent.waiting, port: null, unhook: null };
    current = request;
    if (!sent.waiting) {
      // A request that can't be sent is the browser's.
      if (send(request, sent.message)) {
        event.preventDefault();
      } else {
        current = null;
      }
      return;
    }
    // A request that waits is sent when the page is in front, and the page isn't
    // told whether it is: it has the browser's own request either way. One that
    // can't be sent leaves the page with that request.
    request.unhook = whenInFront(() => {
      if (!send(request, sent.message)) {
        end(request);
      }
    });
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
      end(current);
    }
  }

  // The page is navigated away from, or closed: its request ends, as a browser
  // ends its own when the page goes, so that a prompt for it doesn't outlive it
  // and doesn't keep the tab's next page from asking. A page the browser keeps
  // to restore finds its request refused.
  function onPageHide() {
    if (current !== null) {
      answer(current, { outcome: 'refused' });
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
    window.removeEventListener('pagehide', onPageHide);
    if (current !== null) {
      answer(current, { outcome: 'browser' });
    }
    try {
      chrome.runtime.onMessage.removeListener(onMessage);
    } catch (e) {
      // Nothing to remove it from once the extension is gone.
    }
  }

  try {
    window.addEventListener(REQUEST, onRequest);
    window.addEventListener(CANCEL, onCancel);
    window.addEventListener('pagehide', onPageHide);
    chrome.runtime.onMessage.addListener(onMessage);
  } catch (e) {
    stop();
  }
})();
