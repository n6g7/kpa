// Part of the test extension only; it is not in the trees that ship. It runs in
// the page's own world before the extension's page script, which the hook
// registers ahead of it, and counts the calls of the browser's own
// `navigator.credentials.get` in `window.__nativeGets`: the page script keeps
// whatever `get` is there when it runs, and so calls this one in place of the
// browser's, which it calls in turn. A request kpa answers never reaches the
// browser's own `get`, and one the page script leaves to the browser does.
(() => {
  const credentials = navigator.credentials;
  if (!credentials) {
    return;
  }
  const container = Object.getPrototypeOf(credentials);
  const get = container.get;
  window.__nativeGets = 0;
  container.get = function witnessed() {
    window.__nativeGets += 1;
    return Reflect.apply(get, this, arguments);
  };
})();
