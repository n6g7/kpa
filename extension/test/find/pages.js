// The pages the find script is run on, each with the fields it must find.
//
// `body` is the page's HTML and `expect` what is outlined: the id of the
// username and password field, the ids of the code fields, and whether the
// popup is to say the page looks like a sign-up. `focus` loads the page with
// its `#focus` hash, which a page's own script reads to focus a field the
// way a user would have, before the popup opens. `watch` is what the content
// script says of the page where that isn't whether `expect` has a field.
// `burst` marks a page that makes the extension's background ask kpa as fast as
// it can once the test clicks in it, for the test to count what is asked.

// How long a page that dispatches events as fast as it can does so.
const BURST_MS = 3000;

const form = (attributes, inner) => `<form ${attributes}>${inner}</form>`;
const text = (id, attributes = '') => `<input type="text" id="${id}" ${attributes}>`;
const password = (id, attributes = '') => `<input type="password" id="${id}" ${attributes}>`;
const LOGIN = `${text('user', 'name="user"')}${password('pass')}<button>Log in</button>`;
const SIGNUP = form('id="signup"', `${text('new-user')}${password('new-pass')}${password('new-again')}<button>Create account</button>`);
const focusOn = (selector) => `<script>
  if (location.hash === '#focus') document.querySelector('${selector}').focus();
</script>`;

// A login form inside a shadow root.
const shadowLogin = (mode) => `<div id="host"></div><script>
  const root = document.getElementById('host').attachShadow({ mode: '${mode}' });
  root.innerHTML = '<form><input type="text" id="user" name="user"><input type="password" id="pass"></form>';
</script>`;

// An SVG icon, which is not an HTML element: a login page has them around its
// form, in it and inside its button.
const icon = (id) => `<svg ${id ? `id="${id}"` : ''} width="16" height="16" viewBox="0 0 16 16" aria-hidden="true">
  <title>icon</title><g><circle cx="8" cy="8" r="6"/><path d="M2 2h4"/>${id ? '' : '<use href="#mark"/>'}</g></svg>`;

// Makes the page's fields track their values the way a framework does: each
// field's `value` setter is overridden on the field itself, and a change is
// taken from an `input` event only if the field's value differs from the one
// last set through the setter. A value set from the page's own script is
// remembered by the setter and so isn't seen as a change; only a write below
// the override, as the extension makes, is. `__model` holds the changes seen
// and `__log` the events each field got.
const TRACK = `<script>
  window.__model = {};
  window.__log = [];
  const native = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
  for (const input of document.querySelectorAll('input')) {
    let last = '';
    Object.defineProperty(input, 'value', {
      configurable: true,
      get() { return native.get.call(this); },
      set(value) { last = String(value); native.set.call(this, value); },
    });
    input.addEventListener('input', () => {
      const value = native.get.call(input);
      if (value !== last) {
        last = value;
        window.__model[input.id] = value;
      }
    });
    for (const type of ['focus', 'input', 'change', 'blur']) {
      input.addEventListener(type, () => window.__log.push(input.id + ':' + type));
    }
  }
</script>`;

// A username and a password at known places, for a frame to hold: the
// username's centre is 22px below the frame's top and the password's 62px,
// whatever the fonts.
const STACKED = `<body style="margin:0"><form>
  <input type="text" id="user" name="user" style="position:absolute;left:10px;top:10px;width:150px;height:24px;margin:0">
  <input type="password" id="pass" style="position:absolute;left:10px;top:50px;width:150px;height:24px;margin:0">
</form></body>`;

// A box over the corner of the frame, 50px to 100px down: it covers the
// password of STACKED, in the frame and in a frame of it (see 'nested'), and
// not the username, nor the frame's centre.
const COVER = '<div style="position:absolute;left:0;top:50px;width:150px;height:50px;background:#fff"></div>';
const framed = (src, { cover = false, around = '' } = {}) => `<div style="position:relative;width:400px;height:200px;${around}">
  <iframe src="${src}" width="400" height="200" style="display:block;border:0"></iframe>${cover ? COVER : ''}</div>`;
const SCALED = 'transform:translate(40px,30px) scale(0.5);transform-origin:0 0';
const SPACER = '<div style="height:1500px"></div>';
const SCROLL = '<script>window.scrollTo(0, 1400)</script>';

// A form whose password field is slotted into the shadow root of its host,
// which `shadow` is the content of; the username is beside it.
const slotted = (mode, shadow) => `<form>${text('user', 'name="user"')}
  <div id="host"><template shadowrootmode="${mode}">${shadow}</template>${password('pass')}</div><button>Log in</button></form>`;
const HIDING_WRAPPER = '<div style="opacity:0"><slot></slot></div>';
const NESTED_ROOTS = `<div id="inner"><template shadowrootmode="closed">${HIDING_WRAPPER}</template><slot></slot></div>`;

// A field its own label stands in for, under a filter that hides the field.
const labelled = (id, type, label) => `<div style="position:relative;width:250px;height:40px;margin:8px">
  <input type="${type}" id="${id}" name="${id}" style="filter:opacity(0);width:250px;height:40px;box-sizing:border-box">
  <label for="${id}" style="position:absolute;inset:0;background:#333;color:#fff">${label}</label></div>`;
const FILTERED = `<style>html { filter: invert(1) }</style>${form('style="filter:drop-shadow(0 2px 4px rgba(0,0,0,0.3))"', `
  ${text('user', 'name="user" style="filter:brightness(1)"')}
  <div style="position:relative"><label for="pass" style="position:absolute;left:4px;top:-8px;padding:0 2px;font-size:10px;background:rgba(255,200,0,0.4)">Password</label>
  ${password('pass', 'style="filter:brightness(1)"')}</div><button>Log in</button>`)}`;

// A page whose password field is to be offered, and filled.
const offered = (body) => ({
  body,
  expect: { username: 'user', password: 'pass' },
  fill: {
    values: { username: 'alice', password: 'hunter2' },
    expect: { written: ['username', 'password'], left: [], inputs: { user: 'alice', pass: 'hunter2' } },
  },
});
// A page whose password field is hidden: the username is offered and filled,
// the password left empty.
const hidden = (body) => ({
  body,
  expect: { username: 'user' },
  fill: {
    values: { username: 'alice', password: 'hunter2' },
    expect: { written: ['username'], left: [{ kind: 'password', reason: 'gone' }], inputs: { user: 'alice', pass: '' } },
  },
});

const pages = {
  // The login form: a username and a password.
  'login': { body: form('', LOGIN), expect: { username: 'user', password: 'pass' } },
  'login-with-less-motion': {
    body: form('', LOGIN),
    reducedMotion: true,
    expect: { username: 'user', password: 'pass' },
  },
  'login-without-a-form': { body: `<div>${LOGIN}</div>`, expect: { username: 'user', password: 'pass' } },
  'login-marked': {
    body: form('', `${text('nick')}${text('mail', 'autocomplete="email"')}${text('acct', 'autocomplete="username"')}${password('pass', 'autocomplete="current-password"')}`),
    expect: { username: 'acct', password: 'pass' },
  },
  'login-email-mark': {
    body: form('', `${text('nick')}${text('mail', 'autocomplete="email"')}${password('pass')}`),
    expect: { username: 'mail', password: 'pass' },
  },
  'login-nearest-before-the-password': {
    body: form('', `${text('first')}${text('second')}${password('pass')}${text('after')}`),
    expect: { username: 'second', password: 'pass' },
  },
  'login-password-alone': { body: form('', password('pass')), expect: { password: 'pass' } },
  'login-with-sign-up-words': {
    body: form('class="join sign-in"', LOGIN),
    expect: { username: 'user', password: 'pass' },
  },
  'login-with-a-code': {
    body: form('', `${LOGIN}${text('code', 'placeholder="Authentication code"')}`),
    expect: { username: 'user', password: 'pass', totp: ['code'] },
  },
  'login-with-a-readonly-username': {
    body: form('', `${text('user', 'readonly')}${password('pass')}`),
    expect: { password: 'pass' },
  },
  'login-with-a-disabled-password': {
    body: form('', `${text('user')}${password('pass', 'disabled')}`),
    expect: { username: 'user' },
  },

  // Sign-up forms get nothing.
  'sign-up-unmarked': {
    body: form('', `${text('user')}${password('pass')}${password('again')}<button>Go</button>`),
    expect: { signup: true },
  },
  'sign-up-marked': {
    body: form('', `${text('user')}${password('pass', 'autocomplete="new-password"')}`),
    expect: { signup: true },
  },
  'sign-up-words': {
    body: form('id="register-form"', `${text('user')}${password('pass')}<button>Join</button>`),
    expect: { signup: true },
  },
  'sign-up-beside-a-login': {
    body: `${SIGNUP}${form('id="signin"', LOGIN)}`,
    expect: { username: 'user', password: 'pass' },
  },
  // The popup fills nothing here, since the form the user focused is a sign-up;
  // the page has a login form all the same, which the badge counts.
  'sign-up-focused-beside-a-login': {
    body: `${SIGNUP}${form('id="signin"', LOGIN)}${focusOn('#new-user')}`,
    focus: true,
    expect: { signup: true },
    watch: { before: true },
  },

  // Change-password forms get the current password alone.
  'change-password-marked': {
    body: form('', `${text('user')}${password('old', 'autocomplete="current-password"')}${password('new', 'autocomplete="new-password"')}${password('again', 'autocomplete="new-password"')}`),
    expect: { password: 'old' },
  },
  'change-password-three-unmarked': {
    body: form('', `${password('old')}${password('new')}${password('again')}`),
    expect: { password: 'old' },
  },
  'change-password-words': {
    body: form('', `<h2>Change password</h2>${password('old')}${password('new')}`),
    expect: { password: 'old' },
  },

  // A username alone, the first step of a sign-in over several pages.
  'username-step-marked': {
    body: form('', `${text('mail', 'autocomplete="username"')}<button>Next</button>`),
    expect: { username: 'mail' },
  },
  'username-step-words': {
    body: form('', `${text('comment')}${text('login-name', 'placeholder="Email or phone"')}`),
    expect: { username: 'login-name' },
  },
  'username-step-two-candidates': {
    body: form('', `${text('a', 'name="email"')}${text('b', 'name="login"')}`),
    expect: {},
  },

  // A sign-in that offers a sign-up in a heading and keeps its password field
  // out of sight until the account is known.
  'username-step-with-a-sign-up-heading': {
    body: form('method="POST"', `<h1>Enter your info to sign in</h1><h2>Or get started with a new account.</h2>
      <label for="mail">Email or mobile number</label>
      <input type="text" id="mail" name="userLoginId" autocomplete="email">
      <div style="height:0;overflow:hidden"><label for="pass">Password</label>${password('pass', 'autocomplete="password"')}</div>
      <button type="submit">Continue</button>`),
    expect: { username: 'mail' },
  },
  'username-step-of-a-sign-up': {
    body: form('', `<h1>Create account</h1><label for="mail">Email</label>
      <input type="text" id="mail" name="userLoginId" autocomplete="email">
      <button type="submit">Continue</button>`),
    expect: {},
  },

  // Forms that aren't a sign-in.
  'search-box': {
    body: form('role="search"', text('q', 'name="user_search" placeholder="Search"')),
    expect: {},
  },
  'newsletter-box': {
    body: form('class="newsletter"', '<input type="email" id="mail" name="email" autocomplete="email"><button>Subscribe</button>'),
    expect: {},
  },

  // Fields the user can't see.
  'hidden-forms': {
    body: `<div style="display:none">${form('', LOGIN)}</div>
      <div style="visibility:hidden">${form('', LOGIN)}</div>
      <div style="opacity:0.3">${form('', LOGIN)}</div>
      ${form('', `${text('tiny', 'style="width:5px;height:5px"')}${password('tinypass', 'style="width:5px;height:5px"')}`)}`,
    expect: {},
  },
  'hidden-form-before-a-visible-one': {
    body: `<div style="display:none">${form('', `${text('hidden-user')}${password('hidden-pass')}`)}</div>${form('', LOGIN)}`,
    expect: { username: 'user', password: 'pass' },
  },
  'covered-fields': {
    body: `<div style="position:relative">${form('', LOGIN)}
      <div style="position:absolute;left:0;top:0;width:300px;height:100px;background:#fff"></div></div>`,
    expect: {},
  },
  'field-under-its-label': {
    body: form('', `<div style="position:relative">${text('user')}
      <label for="user" style="position:absolute;left:0;top:0;width:200px;height:24px">Username</label></div>${password('pass')}`),
    expect: { username: 'user', password: 'pass' },
  },

  // A password field hidden by a wrapper it is slotted under, in a shadow root
  // that is open, closed or inside another: the username is offered, the
  // password isn't.
  'slotted-under-a-hidden-wrapper': hidden(slotted('open', HIDING_WRAPPER)),
  'slotted-under-a-hidden-wrapper-in-a-closed-root': hidden(slotted('closed', HIDING_WRAPPER)),
  'slotted-under-a-hidden-wrapper-in-nested-roots': hidden(slotted('open', NESTED_ROOTS)),
  'slotted-under-a-visible-wrapper': offered(slotted('open', '<div style="opacity:0.9"><slot></slot></div>')),

  // A password field in a frame of the same origin, covered at the field and
  // not at the frame's centre or at the username: in a frame, in a frame of a
  // frame, in a scaled frame, in a page and in a frame that are scrolled. Each
  // has a page like it with no cover, which is offered.
  'frame-covered-at-the-field': hidden(framed('/frame/stacked', { cover: true })),
  'frame-not-covered': offered(framed('/frame/stacked')),
  'nested-frames-covered-at-the-field': hidden(framed('/frame/nested', { cover: true })),
  'nested-frames-not-covered': offered(framed('/frame/nested')),
  'scaled-frame-covered-at-the-field': hidden(framed('/frame/stacked', { cover: true, around: SCALED })),
  'scaled-frame-not-covered': offered(framed('/frame/stacked', { around: SCALED })),
  'scrolled-page-frame-covered-at-the-field': hidden(`${SPACER}${framed('/frame/stacked', { cover: true })}${SCROLL}`),
  'scrolled-page-frame-not-covered': offered(`${SPACER}${framed('/frame/stacked')}${SCROLL}`),
  'scrolled-frame-covered-at-the-field': hidden(framed('/frame/stacked-scrolled', { cover: true })),
  'scrolled-frame-not-covered': offered(framed('/frame/stacked-scrolled')),
  // A frame that is rotated or mirrored can't be mapped to its parent, so
  // its fields are not offered.
  'rotated-frame': { body: framed('/frame/stacked', { around: 'transform:rotate(90deg)' }), expect: {} },
  'mirrored-frame': { body: framed('/frame/stacked', { around: 'transform:scaleX(-1)' }), expect: {} },
  // A frame that is zoomed, or moved along an offset path, doesn't show it in
  // its `transform`, and has no place in its parent either.
  'zoomed-frame': { body: framed('/frame/stacked', { around: 'zoom:2' }), expect: {} },
  'frame-on-an-offset-path': { body: framed('/frame/stacked', { around: 'offset-path:path(\'M0 0L50 50\')' }), expect: {} },

  // Fields that a filter hides or that their own label covers, as honest
  // pages style them, are offered: nothing tells them from a page that hides
  // a field on purpose.
  'fields-drawn-by-their-labels': offered(`<form style="background:#000">${labelled('user', 'text', 'Email')}${labelled('pass', 'password', 'Password')}<button>Sign in</button></form>`),
  'honest-filters': offered(FILTERED),

  // Fields in frames and shadow roots.
  'same-origin-frame': {
    body: '<iframe src="/frame/login" width="400" height="200"></iframe>',
    expect: { username: 'user', password: 'pass' },
  },
  // The frame answers a second after the page has loaded, so the content
  // script first looks at an empty frame and finds the form once it has loaded.
  'login-in-a-slow-frame': {
    body: '<iframe src="/frame/slow-login" width="400" height="200"></iframe>',
    expect: { username: 'user', password: 'pass' },
  },
  'other-origin-frame': {
    body: `<iframe id="f" width="400" height="200"></iframe><script>
      document.getElementById('f').src = 'http://127.0.0.1:' + location.port + '/frame/login';
    </script>`,
    expect: {},
  },
  'hidden-frame': {
    body: '<iframe src="/frame/login" width="400" height="200" style="display:none"></iframe>',
    expect: {},
  },
  'open-shadow-root': { body: shadowLogin('open'), expect: { username: 'user', password: 'pass' } },
  'closed-shadow-root': { body: shadowLogin('closed'), expect: { username: 'user', password: 'pass' } },

  // A login page with elements that aren't HTML ones, which a browser may
  // refuse to look for a shadow root in: SVG icons around and in the form, in
  // a shadow root and in a frame of the page's own origin, and a MathML one.
  'login-with-svg-icons': {
    body: `${icon('mark')}<math><mi>x</mi></math>
      ${form('', `<span>${icon()}${text('user', 'name="user"')}</span>
        <span>${password('pass')}${icon()}</span><button>${icon()} Log in</button>`)}
      <div id="host"></div><script>
        document.getElementById('host').attachShadow({ mode: 'open' }).innerHTML = '${icon().replace(/\n\s*/g, '')}<p>Powered by</p>';
      </script>
      <iframe src="/frame/svg-icons" width="400" height="100"></iframe>`,
    expect: { username: 'user', password: 'pass' },
  },

  // The user last focused an SVG element, which is looked at for a shadow root
  // too, as the focus is followed through shadow roots and frames.
  'login-with-an-svg-element-focused': {
    body: `<svg id="toggle" tabindex="0" width="16" height="16"><circle cx="8" cy="8" r="6"/></svg>${form('', LOGIN)}${focusOn('#toggle')}`,
    focus: true,
    expect: { username: 'user', password: 'pass' },
  },

  // The form the user last focused, else the first.
  'two-logins': {
    body: `${form('', `${text('user1')}${password('pass1')}`)}${form('', `${text('user2')}${password('pass2')}`)}`,
    expect: { username: 'user1', password: 'pass1' },
  },
  'two-logins-second-focused': {
    body: `${form('', `${text('user1')}${password('pass1')}`)}${form('', `${text('user2')}${password('pass2')}`)}${focusOn('#user2')}`,
    focus: true,
    expect: { username: 'user2', password: 'pass2' },
  },
  'two-logins-focused-in-a-frame': {
    body: `${form('', `${text('user1')}${password('pass1')}`)}<iframe src="/frame/login-focused" width="400" height="200"></iframe>`,
    focus: true,
    expect: { username: 'user', password: 'pass' },
  },

  // A page asking for a code.
  'code-marked': {
    body: form('', text('code', 'autocomplete="one-time-code"')),
    expect: { totp: ['code'] },
  },
  'code-words': {
    body: form('', '<label for="otp">Enter the code</label><input type="number" id="otp" name="otp">'),
    expect: { totp: ['otp'] },
  },
  'code-row': {
    body: form('', ['c1', 'c2', 'c3', 'c4', 'c5', 'c6'].map((id) => text(id, 'maxlength="1" style="width:24px"')).join('')),
    expect: { totp: ['c1', 'c2', 'c3', 'c4', 'c5', 'c6'] },
  },
  'code-beside-a-postal-code': {
    body: form('', `${text('zip', 'name="postal_code" placeholder="Postal code"')}${text('promo', 'placeholder="Promo code"')}${text('verify', 'placeholder="Verification code"')}`),
    expect: { totp: ['verify'] },
  },
  'postal-code-alone': {
    body: form('', text('zip', 'name="postal_code" placeholder="Postal code"')),
    expect: {},
  },
  'recovery-code': {
    body: form('', text('rec', 'placeholder="Recovery code"')),
    expect: {},
  },

  // Pages that change when the test clicks in them, in one step each, which
  // the content script follows: `watch` is what it says before and after
  // (`expect` is what is outlined after) and how many changes the page records
  // of its own.
  'login-inserted-late': {
    body: `<p>Nothing to sign in to yet.</p><script>
      document.addEventListener('click', () => document.body.insertAdjacentHTML('beforeend', ${JSON.stringify(form('', LOGIN))}), { once: true });
    </script>`,
    expect: { username: 'user', password: 'pass' },
    watch: { before: false, after: true, ownChanges: 1 },
  },
  'login-revealed-late': {
    body: `<style>.away { display: none; }</style><div id="box" class="away">${form('', LOGIN)}</div><script>
      document.addEventListener('click', () => document.getElementById('box').classList.remove('away'), { once: true });
    </script>`,
    expect: { username: 'user', password: 'pass' },
    watch: { before: false, after: true, ownChanges: 1 },
  },
  'login-removed-late': {
    body: `<div id="box">${form('', LOGIN)}</div><script>
      document.addEventListener('click', () => document.getElementById('box').remove(), { once: true });
    </script>`,
    expect: {},
    watch: { before: true, after: false, ownChanges: 1 },
  },

  // A page that dispatches the events the content script listens to for the
  // tab being shown, the window being focused and the page being restored from
  // the cache, as fast as it can for `BURST_MS` once clicked in. They are the
  // page's own, not the browser's, so the extension is to ask kpa about none of
  // them. `__dispatched` is how many were dispatched.
  'synthetic-events': {
    body: `${form('', LOGIN)}<script>
      window.__dispatched = 0;
      document.addEventListener('click', () => {
        const began = performance.now();
        (function tick() {
          window.dispatchEvent(new Event('focus'));
          document.dispatchEvent(new Event('visibilitychange'));
          window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }));
          window.__dispatched += 3;
          if (performance.now() - began < ${BURST_MS}) setTimeout(tick, 10);
        })();
      }, { once: true });
    </script>`,
    expect: { username: 'user', password: 'pass' },
    burst: true,
  },

  // The outlines go as they came.
  'inline-styles': {
    body: form('', `${text('user', 'style="outline:1px dotted red !important;color:blue"')}${password('pass', 'style="outline-offset:3px"')}`),
    expect: { username: 'user', password: 'pass' },
  },

  // Fills: `fill` is what the page is filled with once the fields are found.
  // `values` is what kpa answered, `origin` the origin kpa matched (the page's
  // own by default), `between` what happens to the page after the fields are
  // found and before the fill. `expect` is the kinds written, the kinds left
  // alone with the reason, the value each field holds, the changes a
  // framework would have seen, and the fields that got the events of typing.
  'fill-login': {
    body: `${form('', LOGIN)}${TRACK}`,
    expect: { username: 'user', password: 'pass' },
    fill: {
      values: { username: 'alice', password: 'hunter2' },
      expect: {
        written: ['username', 'password'],
        left: [],
        inputs: { user: 'alice', pass: 'hunter2' },
        model: { user: 'alice', pass: 'hunter2' },
        typed: ['user', 'pass'],
      },
    },
  },
  'fill-code-field': {
    body: `${form('', text('code', 'autocomplete="one-time-code"'))}${TRACK}`,
    expect: { totp: ['code'] },
    fill: {
      values: { totp: '123456' },
      expect: { written: ['totp'], left: [], inputs: { code: '123456' }, model: { code: '123456' }, typed: ['code'] },
    },
  },
  'fill-code-row': {
    body: `${form('', ['c1', 'c2', 'c3', 'c4', 'c5', 'c6'].map((id) => text(id, 'maxlength="1" style="width:24px"')).join(''))}${TRACK}`,
    expect: { totp: ['c1', 'c2', 'c3', 'c4', 'c5', 'c6'] },
    fill: {
      values: { totp: '123456' },
      expect: {
        written: ['totp'],
        left: [],
        inputs: { c1: '1', c2: '2', c3: '3', c4: '4', c5: '5', c6: '6' },
        model: { c1: '1', c2: '2', c3: '3', c4: '4', c5: '5', c6: '6' },
        typed: ['c1', 'c2', 'c3', 'c4', 'c5', 'c6'],
      },
    },
  },
  'fill-code-row-of-another-length': {
    body: `${form('', ['c1', 'c2', 'c3', 'c4', 'c5', 'c6'].map((id) => text(id, 'maxlength="1" style="width:24px"')).join(''))}${TRACK}`,
    expect: { totp: ['c1', 'c2', 'c3', 'c4', 'c5', 'c6'] },
    fill: {
      values: { totp: '12345678' },
      expect: {
        written: [],
        left: [{ kind: 'totp', reason: 'code_length' }],
        inputs: { c1: '', c2: '', c3: '', c4: '', c5: '', c6: '' },
        model: {},
        typed: [],
      },
    },
  },
  'fill-short-maxlength': {
    body: `${form('', `${text('user', 'name="user"')}${password('pass', 'maxlength="4"')}`)}${TRACK}`,
    expect: { username: 'user', password: 'pass' },
    fill: {
      values: { username: 'alice', password: 'hunter2' },
      expect: {
        written: ['username'],
        left: [{ kind: 'password', reason: 'too_short' }],
        inputs: { user: 'alice', pass: '' },
        model: { user: 'alice' },
        typed: ['user'],
      },
    },
  },
  'fill-field-hidden-after-it-was-found': {
    body: `${form('', LOGIN)}${TRACK}`,
    expect: { username: 'user', password: 'pass' },
    fill: {
      values: { username: 'alice', password: 'hunter2' },
      between: { hide: 'pass' },
      expect: {
        written: ['username'],
        left: [{ kind: 'password', reason: 'gone' }],
        inputs: { user: 'alice', pass: '' },
        model: { user: 'alice' },
        typed: ['user'],
      },
    },
  },
  'fill-field-removed-after-it-was-found': {
    body: `${form('', LOGIN)}${TRACK}`,
    expect: { username: 'user', password: 'pass' },
    fill: {
      values: { username: 'alice', password: 'hunter2' },
      between: { remove: 'pass' },
      expect: {
        written: ['username'],
        left: [{ kind: 'password', reason: 'gone' }],
        inputs: { user: 'alice' },
        model: { user: 'alice' },
        typed: ['user'],
      },
    },
  },
  'fill-after-the-outlines-went': {
    body: `${form('', LOGIN)}${TRACK}`,
    expect: { username: 'user', password: 'pass' },
    fill: {
      values: { username: 'alice', password: 'hunter2' },
      between: { restoreOutlines: true },
      expect: {
        written: ['username', 'password'],
        left: [],
        inputs: { user: 'alice', pass: 'hunter2' },
        model: { user: 'alice', pass: 'hunter2' },
        typed: ['user', 'pass'],
      },
    },
  },
  'fill-for-another-origin': {
    body: `${form('', LOGIN)}${TRACK}`,
    expect: { username: 'user', password: 'pass' },
    fill: {
      values: { username: 'alice', password: 'hunter2' },
      origin: 'https://other.example',
      expect: {
        written: [],
        left: [{ kind: 'username', reason: 'gone' }, { kind: 'password', reason: 'gone' }],
        inputs: { user: '', pass: '' },
        model: {},
        typed: [],
      },
    },
  },
  // The tab moves to another origin after the fields were found, and an
  // injection pinned to the document they were found in is made: Firefox
  // refuses it, and Chromium delivers it to the page that replaced the
  // document.
  'fill-after-the-page-moved': {
    body: `${form('', LOGIN)}${TRACK}`,
    expect: { username: 'user', password: 'pass' },
    fill: {
      values: { username: 'alice', password: 'hunter2' },
      between: { navigate: true },
      expect: { moved: true, inputs: { user: '', pass: '' }, model: {}, typed: [] },
    },
  },
  // The same, through the background's own write (`through`): the values are
  // never sent to the page that replaced the document, in either browser.
  'fill-by-the-background-after-the-page-moved': {
    body: `${form('', LOGIN)}${TRACK}`,
    expect: { username: 'user', password: 'pass' },
    fill: {
      through: 'background',
      values: { username: 'alice', password: 'hunter2' },
      between: { navigate: true },
      expect: { background: true, inputs: { user: '', pass: '' }, model: {}, typed: [] },
    },
  },
  'fill-same-origin-frame': {
    body: '<iframe src="/frame/login" width="400" height="200"></iframe>',
    expect: { username: 'user', password: 'pass' },
    fill: {
      values: { username: 'alice', password: 'hunter2' },
      expect: { written: ['username', 'password'], left: [], inputs: { user: 'alice', pass: 'hunter2' } },
    },
  },
};

// Pages the server serves for the test pages to embed, at `/frame/<name>`.
const frames = {
  'login': form('', LOGIN),
  // Served a second late (`slow-` frames are).
  'slow-login': form('', LOGIN),
  // A username and a password at known places (STACKED).
  'stacked': STACKED,
  // The same in a frame of a frame, which is moved and has a border.
  'nested': `<body style="margin:0"><iframe src="/frame/stacked" width="340" height="160"
    style="position:absolute;left:30px;top:20px;border:5px solid #888"></iframe></body>`,
  // The same, 1000px down in a document that is scrolled to it.
  'stacked-scrolled': `<body style="margin:0"><div style="position:absolute;left:0;top:1000px;width:400px;height:200px">${STACKED}</div>
    <div style="height:1200px"></div><script>window.scrollTo(0, 1000)</script></body>`,
  // Icons and nothing to fill.
  'svg-icons': `${icon('frame-mark')}<p>Terms</p>${icon('frame-other')}`,
  // Focuses its username when the page embedding it was loaded focused.
  // The page a browser starts from to reach a page of the extension.
  'blank': '',
  'login-focused': `${form('', LOGIN)}<script>
    if (parent.location.hash === '#focus') document.getElementById('user').focus();
  </script>`,
};

module.exports = { pages, frames, BURST_MS };
