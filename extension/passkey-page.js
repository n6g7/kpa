// The page script: it replaces `navigator.credentials.get` for a request to
// sign in with a passkey, and hands the request to the relay (passkey-relay.js)
// to ask kpa. It runs in the page's own JavaScript world, at `document_start`
// in every frame, before any script of the page's, for a user who has turned
// on passkeys in the settings page (docs/browser.md § 6.5).
//
// A request it takes is one for a passkey: `publicKey` and nothing else asked
// for, `mediation` absent, `optional`, `required` or `conditional`, with options
// in the form WebIDL reads without a conversion, and extensions kpa can answer
// without an output of its own. Every other call is the browser's own, with the
// arguments and the receiver the page gave: a request for none (`silent`) or
// with a mediation this script doesn't know, one for a password or a federated
// credential, one with an option of an odd shape or an extension kpa has no
// output for, and a call on anything but `navigator.credentials`.
//
// A request from a site's button, `mediation` absent, `optional` or `required`,
// is kpa's to answer or refuse, as the next paragraphs say. A request that
// waits, `conditional`, is the page's as it loads, waiting for a passkey to be
// picked: it is the browser's own request, made at once as the page asked, and
// kpa is offered the same one through the relay a task later, which sends it
// once the page is in front. The page's promise follows whichever answers
// first. kpa answers with an assertion or not at all: a refusal, no passkey and
// every other answer leave the page with the browser's request, as if kpa
// weren't there. The browser's request is ended, through a signal of this
// script's own that stands in for the page's, when kpa's assertion settles the
// promise. The page's `signal` ends both. Neither browser uses a conditional
// request's `timeout`, nor does this script.
//
// It sends the relay what kpa needs of the request and nothing the page didn't
// give: the challenge and the credential ids it accepts as base64url, and the
// site's id (`rpId`) exactly as the page wrote it, which kpa compares byte for
// byte. The origin is not in it. The background takes that from the browser.
// Whether the document may ask at all (a sandboxed one, a frame of another
// origin) is the relay's to say: a request it doesn't take is the browser's.
//
// What kpa answers a button's request decides the rest:
// - an assertion becomes the `PublicKeyCredential` a browser would give;
// - a refusal (a deny, a prompt that timed out, a page that is navigated away
//   from) is a `NotAllowedError`, the error WebAuthn gives when the user
//   declines;
// - anything else, and a relay that takes nothing, leaves the request to the
//   browser's own `get`. If the page had the focus when it asked, it first
//   waits a few seconds for it to come back, which kpa's prompt took and
//   Firefox wants back before it takes a request.
//
// The page's `signal` and `timeout` end a button's request here and tell the
// relay, which ends it in the background, in the host and in kpa. Once the
// browser's own `get` has the request, they are its own again.
//
// What a page does to the built-ins after this script has run can break its own
// sign-in and nothing more: the script keeps its own copy of the functions that
// carry a request, and everything that keeps a request from signing for another
// document is decided in worlds the page can't reach.
(() => {
  const credentials = navigator.credentials;
  if (!window.isSecureContext || !credentials || typeof PublicKeyCredential !== 'function') {
    return;
  }

  const NativePromise = Promise;
  const { apply } = Reflect;
  const { stringify, parse } = JSON;
  const { create, defineProperty, getOwnPropertyDescriptor, getPrototypeOf, keys } = Object;
  const { isView } = ArrayBuffer;
  const byteLength = getOwnPropertyDescriptor(ArrayBuffer.prototype, 'byteLength').get;
  const abortedOf = getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted').get;
  const reasonOf = getOwnPropertyDescriptor(AbortSignal.prototype, 'reason').get;
  const { addEventListener, removeEventListener, dispatchEvent } = EventTarget.prototype;
  const { setTimeout: later, clearTimeout: cancelLater } = window;
  const { then } = Promise.prototype;
  const Controller = AbortController;
  const { abort } = Controller.prototype;
  const signalOf = getOwnPropertyDescriptor(Controller.prototype, 'signal').get;
  const Notice = CustomEvent;
  const { PublicKeyCredential: Credential, AuthenticatorAssertionResponse: Assertion } = window;
  const credentialPrototype = Credential.prototype;
  const assertionPrototype = Assertion.prototype;

  // The events the script and the relay talk through. Each carries its data as
  // JSON text, the one form both browsers hand across worlds as it is.
  const REQUEST = 'kpa-passkey-request';
  const CANCEL = 'kpa-passkey-cancel';
  const ANSWER = 'kpa-passkey-answer';

  // A browser clamps a request's timeout to a range of its own, as WebAuthn
  // lets it; a prompt needs time to be answered.
  const MIN_TIMEOUT_MS = 10 * 1000;
  const MAX_TIMEOUT_MS = 10 * 60 * 1000;

  // How long the browser's own `get` waits for the page to have the focus back
  // after kpa's prompt, which is the longest a prompt takes to close.
  const FOCUS_WAIT_MS = 5 * 1000;

  // The most of base64url the relay is sent: kpa takes a request of 64 KiB at
  // most, whole, and refuses a longer one. (The relay checks it again.)
  const MAX_SENT = 48 * 1024;

  const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

  function encode(bytes) {
    let text = '';
    for (let i = 0; i < bytes.length; i += 3) {
      const chunk = (bytes[i] << 16) | ((bytes[i + 1] || 0) << 8) | (bytes[i + 2] || 0);
      text += ALPHABET[chunk >> 18] + ALPHABET[(chunk >> 12) & 63];
      if (i + 1 < bytes.length) {
        text += ALPHABET[(chunk >> 6) & 63];
      }
      if (i + 2 < bytes.length) {
        text += ALPHABET[chunk & 63];
      }
    }
    return text;
  }

  // The bytes of base64url text, or null if it isn't that.
  function decode(text) {
    if (typeof text !== 'string' || text.length % 4 === 1) {
      return null;
    }
    const bytes = new Uint8Array(Math.floor((text.length * 3) / 4));
    let bits = 0;
    let held = 0;
    let at = 0;
    for (let i = 0; i < text.length; i++) {
      const value = ALPHABET.indexOf(text[i]);
      if (value < 0) {
        return null;
      }
      bits = (bits << 6) | value;
      held += 6;
      if (held >= 8) {
        held -= 8;
        bytes[at++] = (bits >> held) & 255;
        bits &= (1 << held) - 1;
      }
    }
    return bytes;
  }

  const isArrayBuffer = (value) => {
    try {
      byteLength.call(value);
      return true;
    } catch (e) {
      return false;
    }
  };

  // The bytes of a `BufferSource`, or null for anything else.
  function bytesOf(value) {
    if (isView(value)) {
      const { buffer, byteOffset, byteLength: length } = value;
      return isArrayBuffer(buffer) ? new Uint8Array(buffer, byteOffset, length) : null;
    }
    return isArrayBuffer(value) ? new Uint8Array(value) : null;
  }

  const isSignal = (value) => {
    try {
      abortedOf.call(value);
      return true;
    } catch (e) {
      return false;
    }
  };

  // The other kinds of credential a call can ask for besides a passkey.
  const OTHER_KINDS = ['password', 'federated', 'identity', 'otp', 'digital'];

  // The extension inputs kpa answers without an output of its own: `uvm` and
  // `credProps` have none to give, and a site that sends `appid` (to keep its
  // old U2F keys working) is told with `appid: false` that the authenticator
  // data carries the hash of the site's id (WebAuthn § 10.1). A site that asks
  // for any other, `prf` and `largeBlob` among them, needs an output kpa can't
  // make: its request is the browser's.
  //
  // The outputs for `extensions`, or null if there is an input kpa has no answer
  // for.
  function extensionOutputs(extensions) {
    if (extensions === undefined || extensions === null) {
      return {};
    }
    if (typeof extensions !== 'object') {
      return null;
    }
    const outputs = {};
    for (const name of keys(extensions)) {
      const input = extensions[name];
      if (input === undefined || name === 'uvm' || name === 'credProps') {
        continue;
      }
      if (name !== 'appid' || typeof input !== 'string') {
        return null;
      }
      outputs.appid = false;
    }
    return outputs;
  }

  // What a call asks of the relay, `{wire, signal, timeout, outputs, waiting}`,
  // or null if the call is not one for a passkey, from a site's button or, with
  // `waiting`, from a page that waits for one. It throws when the page's options
  // do, as they would for the browser: the caller treats that as null.
  function readRequest(options) {
    if (options === null || typeof options !== 'object') {
      return null;
    }
    const { publicKey, mediation, signal } = options;
    if (publicKey === null || typeof publicKey !== 'object') {
      return null;
    }
    if (OTHER_KINDS.some((kind) => options[kind] !== undefined)) {
      return null;
    }
    const waiting = mediation === 'conditional';
    if (mediation !== undefined && mediation !== 'optional' && mediation !== 'required' && !waiting) {
      return null;
    }
    if (signal !== undefined && !isSignal(signal)) {
      return null;
    }
    const { challenge, rpId, allowCredentials, timeout, extensions } = publicKey;
    const challengeBytes = bytesOf(challenge);
    if (challengeBytes === null || (rpId !== undefined && typeof rpId !== 'string')) {
      return null;
    }
    const outputs = extensionOutputs(extensions);
    if (outputs === null) {
      return null;
    }
    if (timeout !== undefined && !(typeof timeout === 'number' && timeout >= 0 && timeout < Infinity)) {
      return null;
    }
    const ids = [];
    if (allowCredentials !== undefined) {
      if (!Array.isArray(allowCredentials)) {
        return null;
      }
      for (let i = 0; i < allowCredentials.length; i++) {
        const entry = allowCredentials[i];
        if (entry === null || typeof entry !== 'object' || entry.type !== 'public-key') {
          return null;
        }
        const id = bytesOf(entry.id);
        if (id === null) {
          return null;
        }
        ids.push(id);
      }
    }
    // What base64url makes of the bytes, counted before they are encoded.
    const sent = [challengeBytes, ...ids].reduce((sum, bytes) => sum + Math.ceil((bytes.length * 4) / 3), 0)
      + (rpId === undefined ? 0 : rpId.length);
    if (sent > MAX_SENT) {
      return null;
    }
    const wire = { challenge: encode(challengeBytes), allow: ids.map(encode) };
    if (rpId !== undefined) {
      wire.rpId = rpId;
    }
    if (waiting) {
      wire.waiting = true;
    }
    return { wire, signal, timeout, outputs, waiting };
  }

  const notAllowed = () => new DOMException('The operation either timed out or was not allowed.', 'NotAllowedError');
  const aborted = (signal) => {
    const reason = reasonOf.call(signal);
    return reason === undefined ? new DOMException('The operation was aborted.', 'AbortError') : reason;
  };

  // The `PublicKeyCredential` a browser gives for an assertion kpa answered
  // with, or null if the answer isn't well formed. A browser makes these
  // objects itself and no page can: the objects have the real prototypes, and
  // hold the values themselves, which the prototypes' accessors, being for the
  // browser's own objects, would refuse.
  function credentialOf(assertion, outputs) {
    const buffers = {};
    for (const name of ['credential_id', 'client_data', 'authenticator_data', 'signature', 'user_handle']) {
      const bytes = decode(assertion[name]);
      if (bytes === null) {
        return null;
      }
      buffers[name] = bytes.buffer;
    }
    const userHandle = buffers.user_handle.byteLength === 0 ? null : buffers.user_handle;
    const field = (value) => ({ value, enumerable: false });
    const response = create(assertionPrototype, {
      clientDataJSON: field(buffers.client_data),
      authenticatorData: field(buffers.authenticator_data),
      signature: field(buffers.signature),
      userHandle: field(userHandle),
    });
    const json = () => ({
      id: assertion.credential_id,
      rawId: assertion.credential_id,
      response: {
        clientDataJSON: assertion.client_data,
        authenticatorData: assertion.authenticator_data,
        signature: assertion.signature,
        ...(userHandle !== null && { userHandle: assertion.user_handle }),
      },
      authenticatorAttachment: 'platform',
      clientExtensionResults: { ...outputs },
      type: 'public-key',
    });
    return create(credentialPrototype, {
      id: field(assertion.credential_id),
      rawId: field(buffers.credential_id),
      response: field(response),
      type: field('public-key'),
      authenticatorAttachment: field('platform'),
      getClientExtensionResults: field(() => ({ ...outputs })),
      toJSON: field(json),
    });
  }

  const original = getPrototypeOf(credentials).get;
  let counter = 0;

  // The request with kpa, from the call to what the page gets.
  function signIn(self, args, { wire, signal, timeout, outputs }) {
    return new NativePromise((resolve, reject) => {
      const id = ++counter;
      // Whether the page had the focus when it asked: a page that hadn't isn't
      // waiting for it back.
      const hadFocus = document.hasFocus();
      let timer = null;
      let focusTimer = null;

      // Takes every hook of the request off.
      function release() {
        removeEventListener.call(window, ANSWER, onAnswer);
        removeEventListener.call(window, 'focus', onFocus);
        if (signal !== undefined) {
          removeEventListener.call(signal, 'abort', onAbort);
        }
        cancelLater.call(window, timer);
        cancelLater.call(window, focusTimer);
      }

      // The page's own end: the relay is told, so that kpa is.
      function end(error) {
        release();
        dispatchEvent.call(window, new Notice(CANCEL, { detail: stringify({ id }) }));
        reject(error);
      }

      function onAbort() {
        end(aborted(signal));
      }

      // The browser's own `get`, with what the page gave.
      function toBrowser() {
        release();
        try {
          resolve(apply(original, self, args));
        } catch (error) {
          reject(error);
        }
      }

      function onFocus() {
        if (document.hasFocus()) {
          toBrowser();
        }
      }

      // The browser's own `get`, once the page has the focus back, if it had it
      // when it asked, and for no longer than `FOCUS_WAIT_MS`: a browser that
      // refuses a call from a page without the focus says so, and a page that
      // never gets it back is not left waiting.
      function whenFocused() {
        removeEventListener.call(window, ANSWER, onAnswer);
        if (!hadFocus || document.hasFocus()) {
          toBrowser();
        } else {
          addEventListener.call(window, 'focus', onFocus);
          focusTimer = later.call(window, toBrowser, FOCUS_WAIT_MS);
        }
      }

      function onAnswer(event) {
        let answer;
        try {
          answer = parse(event.detail);
        } catch (e) {
          return;
        }
        if (answer === null || typeof answer !== 'object' || answer.id !== id) {
          return;
        }
        if (answer.outcome === 'signed' && answer.assertion) {
          const credential = credentialOf(answer.assertion, outputs);
          if (credential !== null) {
            release();
            resolve(credential);
            return;
          }
        } else if (answer.outcome === 'refused') {
          release();
          reject(notAllowed());
          return;
        }
        whenFocused();
      }

      addEventListener.call(window, ANSWER, onAnswer);
      if (signal !== undefined) {
        addEventListener.call(signal, 'abort', onAbort);
      }
      if (timeout !== undefined) {
        timer = later.call(window, () => end(notAllowed()), Math.min(Math.max(timeout, MIN_TIMEOUT_MS), MAX_TIMEOUT_MS));
      }
      // The relay takes the request by cancelling the event. Nobody taking it
      // means the relay isn't there, or has no room.
      const taken = !dispatchEvent.call(window, new Notice(REQUEST, {
        cancelable: true,
        detail: stringify({ id, ...wire }),
      }));
      if (!taken) {
        toBrowser();
      }
    });
  }

  // The request of a page that waits for a passkey: the browser's own request,
  // as the page made it, and the same one offered to kpa. The first of three
  // ends settles the page's promise and ends the other two, in `finish`: the
  // browser's request settling (with the credential or the error the browser
  // gives), kpa's assertion (nothing else of kpa's answer is ever sent), and the
  // page's `signal`. The browsers ignore the timeout of a request that waits, so
  // none is kept: the browser's request is the page's.
  //
  // kpa is offered the request a task after the browser's own `get` is made, and
  // only if it hasn't ended by then. A page can make a second request without
  // ending the first, and the browser decides what that means: Firefox aborts
  // the first, in the same task, which ends it here and tells the relay before
  // the second is offered; Chromium refuses the second, which may take longer
  // than a task, and then the relay, which has one request at a time, takes no
  // second one over the first and the refusal ends it.
  function waitingSignIn(self, args, { wire, signal, outputs }) {
    return new NativePromise((resolve, reject) => {
      const id = ++counter;
      // Ends the browser's request. The page's `signal` stands in for the page's
      // own in the options the browser reads, so that kpa's assertion can.
      const ours = new Controller();
      let settled = false;
      let offered = false;
      let offering = null;

      function finish(settle, value) {
        if (settled) {
          return;
        }
        settled = true;
        cancelLater.call(window, offering);
        removeEventListener.call(window, ANSWER, onAnswer);
        if (signal !== undefined) {
          removeEventListener.call(signal, 'abort', onAbort);
        }
        if (offered) {
          dispatchEvent.call(window, new Notice(CANCEL, { detail: stringify({ id }) }));
        }
        apply(abort, ours, []);
        settle(value);
      }

      // Whether the relay sends it, now or once the page is in front, is not the
      // page's to know: it has the browser's request either way.
      function offer() {
        offered = true;
        dispatchEvent.call(window, new Notice(REQUEST, { detail: stringify({ id, ...wire }) }));
      }

      function onAbort() {
        finish(reject, aborted(signal));
      }

      function onAnswer(event) {
        let answer;
        try {
          answer = parse(event.detail);
        } catch (e) {
          return;
        }
        if (answer === null || typeof answer !== 'object' || answer.id !== id
          || answer.outcome !== 'signed' || !answer.assertion) {
          return;
        }
        const credential = credentialOf(answer.assertion, outputs);
        if (credential !== null) {
          finish(resolve, credential);
        }
      }

      // The browser's own request, with the page's options and this script's
      // signal in place of the page's: the browser reads the options through the
      // object it is given, whose prototype is the page's.
      const options = create(args[0], { signal: { value: apply(signalOf, ours, []), enumerable: true } });
      let own;
      try {
        own = apply(original, self, [options]);
      } catch (error) {
        reject(error);
        return;
      }
      apply(then, own, [(credential) => finish(resolve, credential), (error) => finish(reject, error)]);
      addEventListener.call(window, ANSWER, onAnswer);
      if (signal !== undefined) {
        addEventListener.call(signal, 'abort', onAbort);
      }
      offering = later.call(window, offer, 0);
    });
  }

  // A method, so that it has no `prototype` and can't be constructed, as the
  // browser's own can't.
  const { get } = {
    get() {
      const args = arguments;
      if (this !== credentials) {
        return apply(original, this, args);
      }
      let request = null;
      try {
        request = readRequest(args[0]);
      } catch (e) {
        request = null;
      }
      if (request === null) {
        return apply(original, this, args);
      }
      if (request.signal !== undefined && abortedOf.call(request.signal)) {
        return NativePromise.reject(aborted(request.signal));
      }
      return request.waiting ? waitingSignIn(this, args, request) : signIn(this, args, request);
    },
  };

  const container = getPrototypeOf(credentials);
  defineProperty(container, 'get', { ...getOwnPropertyDescriptor(container, 'get'), value: get });
})();
