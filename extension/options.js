// The settings page: one switch, for the badge on the toolbar icon. The badge
// runs while the switch's setting is on and the extension is allowed to look
// at every page, which the browser lets the user allow or take back. The
// setting is kept in `storage.local` as `badge`, a boolean; the switch shows
// whether the badge runs, and a click on it stores the setting and asks the
// browser for the permission, or gives it back. The page sends the background
// nothing; the background hears of the setting and of the permission from the
// browser (background.js).

// As in the manifest's `optional_host_permissions`.
const SITES = { origins: ['http://*/*', 'https://*/*'] };

const toggle = document.getElementById('badge');
const statusLine = document.getElementById('status');

// Shows whether the badge runs, whoever changed the setting or the permission:
// this page, or the user in the browser's own settings. A setting never stored
// counts as on, so an install that held the permission before the setting was
// stored shows its badge; the background applies the same rule.
async function show() {
  try {
    const { badge } = await chrome.storage.local.get('badge');
    const turnedOn = badge === undefined || badge === true;
    toggle.checked = turnedOn && (await chrome.permissions.contains(SITES));
  } catch (e) {
    toggle.checked = false;
  }
}

// Runs `work`, which resolves to what the browser answered. A browser that
// refuses is said so on the page, and counts as an answer of no.
async function attempt(work) {
  try {
    return await work();
  } catch (e) {
    statusLine.textContent = `The browser refused: ${e.message || e}`;
    return false;
  }
}

// The browser accepts a request for a permission only as the answer to a click
// of the user's, so the setting and the permission are both asked of it in the
// click's own turn, before anything is awaited. The setting goes first, as the
// switch shows it, so that the background, which hears from the browser that
// the permission was granted, finds the setting stored. A request the user
// declines leaves the badge off, and the setting goes back to say so. When the
// browser won't take the permission back, the badge is off all the same, and
// the switch shows it.
toggle.addEventListener('click', async () => {
  statusLine.textContent = '';
  const turningOn = toggle.checked;
  const answer = await attempt(async () => {
    const [, answered] = await Promise.all([
      chrome.storage.local.set({ badge: turningOn }),
      turningOn ? chrome.permissions.request(SITES) : chrome.permissions.remove(SITES),
    ]);
    return answered;
  });
  if (turningOn && !answer) {
    await attempt(() => chrome.storage.local.set({ badge: false }));
  }
  await show();
});

chrome.permissions.onAdded.addListener(show);
chrome.permissions.onRemoved.addListener(show);
show();
