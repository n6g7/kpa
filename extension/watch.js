// The content script: it tells the background whether the page in the tab's
// top frame has a login form, while the popup is closed, so that the toolbar
// icon can show how many logins kpa has for it. It runs only for a user who
// has allowed the extension to look at every page (docs/browser.md), after
// finder.js, which does the looking.
//
// It changes nothing in the page: no highlight, no attribute, no node, no
// event, no request. It only reads, and what it holds is out of the page's
// reach, in the extension's isolated world. It never throws into the page:
// whatever a look raises, the answer stays as it was.
//
// The answer is whether any form of the page has a field a pick would fill
// (`kpaFinder.pageHasLogin`), whichever field the user has focused. The script
// looks when it starts, which is at `document_idle`, and again after the page
// changes: nodes added or removed, and a `class`, `style`, `hidden` or `open`
// attribute changed, which is how a page shows a form it had hidden. A look
// walks the whole page, so changes are coalesced: a look follows the first
// change by `SETTLE_MS`, and by as long as keeps looks to `MAX_SHARE` of the
// time on a page where they are slow. A frame of the page's own origin that
// finishes loading counts as a change. Changes inside a shadow root or a frame
// aren't seen, only what a look finds when something outside them changes.
//
// It sends the background `{type: 'refresh-badge'}`, with nothing else in it,
// when its answer changes, and, while the answer is yes, when the tab is shown,
// the window gets the focus back or the browser restores the page from its
// back/forward cache, since the unlocked databases may have changed meanwhile
// and the browser forgot the badge. Only the browser's own events count for
// those three: the page can dispatch a `focus` or a `visibilitychange` to the
// script's listeners as often as it likes, and a script's event isn't
// `isTrusted`. The background asks back with
// `{type: 'has-login-form'}`, which it answers with `{present}`; with
// `{type: 'stop'}` it stops watching, leaving nothing running.
(() => {
  if (globalThis.kpaWatch) {
    return;
  }

  const SETTLE_MS = 500;
  const MAX_SHARE = 0.05;
  const TELL_DELAY_MS = 100;
  const WATCHED_ATTRIBUTES = ['class', 'style', 'hidden', 'open'];

  // The answer as the last look found it, and the time that look took.
  let present = false;
  let lastCost = 0;
  let lookTimer = null;
  let tellTimer = null;

  // The answer now, or null if the look failed.
  function look() {
    const began = performance.now();
    try {
      return globalThis.kpaFinder.pageHasLogin();
    } catch (e) {
      return null;
    } finally {
      lastCost = performance.now() - began;
    }
  }

  function tell() {
    try {
      const sent = chrome.runtime.sendMessage({ type: 'refresh-badge' });
      if (sent && sent.catch) {
        sent.catch(() => {});
      }
    } catch (e) {
      // The extension was reloaded or removed: this copy of the script has
      // nobody to tell.
      stop();
    }
  }

  function tellSoon() {
    if (tellTimer === null) {
      tellTimer = setTimeout(() => {
        tellTimer = null;
        tell();
      }, TELL_DELAY_MS);
    }
  }

  function check() {
    const answer = look();
    if (answer !== null && answer !== present) {
      present = answer;
      tellSoon();
    }
  }

  function checkSoon() {
    if (lookTimer === null) {
      lookTimer = setTimeout(() => {
        lookTimer = null;
        check();
      }, Math.max(SETTLE_MS, lastCost / MAX_SHARE));
    }
  }

  // The tab came back, as the browser says: an event the page dispatched
  // itself is not that.
  function refreshIfPresent(event) {
    if (present && event.isTrusted) {
      tellSoon();
    }
  }

  function onVisibility(event) {
    if (document.visibilityState === 'visible') {
      refreshIfPresent(event);
    }
  }

  function onPageShow(event) {
    if (event.persisted) {
      refreshIfPresent(event);
    }
  }

  // `load` doesn't bubble, so a frame's is caught on the way down.
  function onLoad(event) {
    const { tagName } = event.target || {};
    if (tagName === 'IFRAME' || tagName === 'FRAME') {
      checkSoon();
    }
  }

  function onMessage(message, sender, sendResponse) {
    if (sender.id !== chrome.runtime.id || !message) {
      return false;
    }
    if (message.type === 'has-login-form') {
      sendResponse({ present });
    } else if (message.type === 'stop') {
      stop();
    }
    return false;
  }

  const observer = new MutationObserver(checkSoon);

  function stop() {
    observer.disconnect();
    clearTimeout(lookTimer);
    clearTimeout(tellTimer);
    document.removeEventListener('visibilitychange', onVisibility);
    document.removeEventListener('load', onLoad, true);
    window.removeEventListener('focus', refreshIfPresent);
    window.removeEventListener('pageshow', onPageShow);
    try {
      chrome.runtime.onMessage.removeListener(onMessage);
    } catch (e) {
      // Nothing to remove it from once the extension is gone.
    }
    delete globalThis.kpaWatch;
  }

  try {
    globalThis.kpaWatch = { stop };
    observer.observe(document, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: WATCHED_ATTRIBUTES,
    });
    document.addEventListener('visibilitychange', onVisibility);
    document.addEventListener('load', onLoad, true);
    window.addEventListener('focus', refreshIfPresent);
    window.addEventListener('pageshow', onPageShow);
    chrome.runtime.onMessage.addListener(onMessage);
    check();
  } catch (e) {
    stop();
  }
})();
