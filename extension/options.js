// The settings page: one switch, for the badge on the toolbar icon. The badge
// needs the extension to look at every page, which the browser lets the user
// allow or take back, so the switch is that permission and nothing else: it
// shows what the browser says is granted, asks for it on a click, and gives it
// back on the next. The page sends the background nothing; the background hears
// of the permission from the browser (background.js).

// As in the manifest's `optional_host_permissions`.
const SITES = { origins: ['http://*/*', 'https://*/*'] };

const toggle = document.getElementById('badge');
const statusLine = document.getElementById('status');

// Shows whether the permission is granted, whoever changed it: this page, or
// the user in the browser's own settings.
async function showPermission() {
  try {
    toggle.checked = await chrome.permissions.contains(SITES);
  } catch (e) {
    toggle.checked = false;
  }
}

// The browser accepts a request for a permission only as the answer to a click
// of the user's, so it is made in the click's own turn, before anything is
// awaited. A request the user declines leaves the permission as it was, and
// the switch goes back to show that.
toggle.addEventListener('click', async () => {
  statusLine.textContent = '';
  const turningOn = toggle.checked;
  try {
    await (turningOn ? chrome.permissions.request(SITES) : chrome.permissions.remove(SITES));
  } catch (e) {
    statusLine.textContent = `The browser refused: ${e.message || e}`;
  }
  await showPermission();
});

chrome.permissions.onAdded.addListener(showPermission);
chrome.permissions.onRemoved.addListener(showPermission);
showPermission();
