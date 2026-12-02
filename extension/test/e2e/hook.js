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
