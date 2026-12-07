// The page script: it replaces `navigator.credentials.get` for a request to
// sign in with a passkey, and hands the request to the relay (passkey-relay.js)
// to ask kpa. It runs in the page's own JavaScript world, at `document_start`
// in every frame, before any script of the page's, for a user who has turned
// on passkeys in the settings page (docs/browser.md § 6.1).
//
// A request it takes is one for a passkey from a site's button: `publicKey`
// and nothing else asked for, `mediation` absent, `optional` or `required`, in
// a secure context whose frames, if it is in one, are all of its own origin,
// with options in the form WebIDL reads without a conversion. Every other call
// is the browser's own, with the arguments and the receiver the page gave: a
// request for a passkey that waits (`conditional`) or for none (`silent`), one
// for a password or a federated credential, one with an option of an odd
// shape, and a call on anything but `navigator.credentials`.
//
// It sends the relay what kpa needs of the request and nothing the page didn't
// give: the challenge and the credential ids it accepts as base64url, and the
// site's id (`rpId`) exactly as the page wrote it, which kpa compares byte for
// byte. The origin is not in it. The background takes that from the browser.
//
// What kpa answers decides the rest:
// - an assertion becomes the `PublicKeyCredential` a browser would give;
// - a refusal (a deny, a prompt that timed out) is a `NotAllowedError`, the
//   error WebAuthn gives when the user declines;
// - anything else, and a relay that takes nothing, leaves the request to the
//   browser's own `get`, once the page has the focus again, which kpa's prompt
//   had and Firefox wants back before it takes a request.
//
// The page's `signal` and `timeout` end the request here and tell the relay,
// which ends it in the background, in the host and in kpa. Once the browser's
// own `get` has the request, they are its own again.
(() => {
  const credentials = navigator.credentials;
  if (!window.isSecureContext || !credentials || typeof PublicKeyCredential !== 'function') {
    return;
  }

  // What the page can't change after this point: the script keeps its own copy
  // of everything it calls.
  const NativePromise = Promise;
  const { apply } = Reflect;
  const { stringify, parse } = JSON;
  const { create, defineProperty, getOwnPropertyDescriptor, getPrototypeOf } = Object;
  const { isView } = ArrayBuffer;
  const byteLength = getOwnPropertyDescriptor(ArrayBuffer.prototype, 'byteLength').get;
  const abortedOf = getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted').get;
  const reasonOf = getOwnPropertyDescriptor(AbortSignal.prototype, 'reason').get;
  const { addEventListener, removeEventListener, dispatchEvent } = EventTarget.prototype;
  const { setTimeout: later, clearTimeout: cancelLater } = window;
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

  // The most of base64url the relay is sent: kpa takes a request of 64 KiB at
  // most, whole, and refuses a longer one.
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

  // Whether this window and every window above it are of one origin: a frame
  // another origin sits in is a request the browser weighs by its own rules.
  function ofOneOrigin() {
    try {
      const { origin } = window.location;
      if (origin === 'null') {
        return false;
      }
      for (let frame = window; frame !== frame.parent;) {
        frame = frame.parent;
        if (frame.location.origin !== origin) {
          return false;
        }
      }
      return true;
    } catch (e) {
      // A window of another origin doesn't say its own.
      return false;
    }
  }

  // The other kinds of credential a call can ask for besides a passkey.
  const OTHER_KINDS = ['password', 'federated', 'identity', 'otp', 'digital'];

  // What a call asks of the relay, `{wire, signal, timeout}`, or null if the
  // call is not one for a passkey from a site's button. It throws when the page's
  // options do, as they would for the browser: the caller treats that as null.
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
    if (mediation !== undefined && mediation !== 'optional' && mediation !== 'required') {
      return null;
    }
    if (signal !== undefined && !isSignal(signal)) {
      return null;
    }
    const { challenge, rpId, allowCredentials, timeout } = publicKey;
    const challengeBytes = bytesOf(challenge);
    if (challengeBytes === null || (rpId !== undefined && typeof rpId !== 'string')) {
      return null;
    }
    if (timeout !== undefined && !(typeof timeout === 'number' && timeout >= 0 && timeout < Infinity)) {
      return null;
    }
    const allow = [];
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
        allow.push(encode(id));
      }
    }
    const wire = { challenge: encode(challengeBytes), allow };
    if (rpId !== undefined) {
      wire.rpId = rpId;
    }
    const sent = wire.challenge.length + allow.reduce((sum, id) => sum + id.length, 0)
      + (rpId === undefined ? 0 : rpId.length);
    if (sent > MAX_SENT) {
      return null;
    }
    return { wire, signal, timeout };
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
  function credentialOf(assertion) {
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
      clientExtensionResults: {},
      type: 'public-key',
    });
    return create(credentialPrototype, {
      id: field(assertion.credential_id),
      rawId: field(buffers.credential_id),
      response: field(response),
      type: field('public-key'),
      authenticatorAttachment: field('platform'),
      getClientExtensionResults: field(() => ({})),
      toJSON: field(json),
    });
  }

  const original = getPrototypeOf(credentials).get;
  let counter = 0;

  // The request with kpa, from the call to what the page gets.
  function signIn(self, args, { wire, signal, timeout }) {
    return new NativePromise((resolve, reject) => {
      const id = ++counter;
      let timer = null;

      // Takes every hook of the request off.
      function release() {
        removeEventListener.call(window, ANSWER, onAnswer);
        removeEventListener.call(window, 'focus', onFocus);
        if (signal !== undefined) {
          removeEventListener.call(signal, 'abort', onAbort);
        }
        cancelLater.call(window, timer);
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

      function whenFocused() {
        removeEventListener.call(window, ANSWER, onAnswer);
        if (document.hasFocus()) {
          toBrowser();
        } else {
          addEventListener.call(window, 'focus', onFocus);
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
          const credential = credentialOf(answer.assertion);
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
        request = ofOneOrigin() ? readRequest(args[0]) : null;
      } catch (e) {
        request = null;
      }
      if (request === null) {
        return apply(original, this, args);
      }
      if (request.signal !== undefined && abortedOf.call(request.signal)) {
        return NativePromise.reject(aborted(request.signal));
      }
      return signIn(this, args, request);
    },
  };

  const container = getPrototypeOf(credentials);
  defineProperty(container, 'get', { ...getOwnPropertyDescriptor(container, 'get'), value: get });
})();
