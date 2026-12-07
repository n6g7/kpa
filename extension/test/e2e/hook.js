// Part of the test extension only; it is not in the trees that ship. The popup
// sends the background its messages, and the background answers only the
// popup. A headless browser can't open the toolbar's popup, so the test's
// driver page (a page of the extension, opened in a tab) sends the same
// messages, and this answers it with the shipped background's own `handle`:
// the same code, native messaging and kpa behind it.

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!sender.url || !sender.url.startsWith(chrome.runtime.getURL('driver.html'))) {
    return false;
  }
  handle(message).then(sendResponse);
  return true;
});

// The witness (witness.js), which counts the calls of the browser's own `get`,
// is registered where passkeys' page script will be, and first, so that the
// page script keeps it as the browser's `get`. A background started again finds
// it registered already.
chrome.scripting.registerContentScripts([{
  id: 'a-witness',
  js: ['witness.js'],
  world: 'MAIN',
  matches: ['https://*/*', 'http://localhost/*', 'http://*.localhost/*'],
  allFrames: true,
  runAt: 'document_start',
}]).catch(() => {});

// The user has turned passkeys on in the settings page, which the test's
// manifest can't: the hosts it grants stand in for the permission the switch
// asks for, and this for the setting it stores.
chrome.storage.local.set({ passkeys: true });
