// Part of the test extension only; it is not in the trees that ship. It runs in
// the page's own world before the extension's page script, which the test's
// background registers ahead of it, and counts the calls of the browser's own
// `navigator.credentials.get` in `window.__nativeGets`, keeping the `signal` of
// each in `window.__nativeSignals`: the page script keeps whatever `get` is
// there when it runs, and so calls this one in place of the browser's, which it
// calls in turn. A request kpa answers never reaches the browser's own `get`,
// and one the page script leaves to the browser does, as does the request a
// page that waits for a passkey makes at once, which kpa's assertion then ends
// through its signal.
(() => {
  const credentials = navigator.credentials;
  if (!credentials) {
    return;
  }
  const container = Object.getPrototypeOf(credentials);
  const get = container.get;
  window.__nativeGets = 0;
  window.__nativeSignals = [];
  container.get = function witnessed(options) {
    window.__nativeGets += 1;
    window.__nativeSignals.push(options && options.signal);
    return Reflect.apply(get, this, arguments);
  };
})();
