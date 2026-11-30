// Finds the fields a pick would fill in the page the tab shows, and outlines
// them: a faint ring in the kind's colour, and a halo of three colours turning around it. Injected into
// the tab's top frame, in the extension's isolated world. Its value is
// `{signup, fields}`: whether the page looks like a sign-up, and the kinds of
// field found with the colour of their outline, in the order username,
// password, totp.
//
// The fields found stay in `globalThis.kpaFound`, with `isUsable`, the gate a
// field has to pass again before fill.js writes to it: they outlive the
// outlines, which are kept apart in `globalThis.kpaOutlines`, with what each
// field's style held before, and its halo, until `restore()` puts the style
// back and ends the halo. That happens by itself when the page's window gets
// the focus back or the user clicks into the page, which is what closing the
// popup does, and when the tab is shown or hidden. Nothing outside the page
// has to remember the outlines.
(() => {
  // The colour of each kind's ring, and the other two of its halo: an accent,
  // and one between the two.
  const COLORS = { username: '#1a73e8', password: '#e37400', totp: '#9334e6' };
  const ACCENTS = { username: '#00b8d4', password: '#ffc107', totp: '#ff4081' };
  const MIDS = { username: '#0d95de', password: '#f29d04', totp: '#c93ac3' };
  // Opacities, as the two hex digits of an alpha channel: translucent, so the
  // field and what is behind it show through.
  const RING_ALPHA = '59';
  const HALO_ALPHA = '40';
  // The halo's three lights orbit the field, a third of a turn apart and this
  // many pixels from its centre line, once in this many milliseconds, in this
  // many steps between which the browser interpolates. Each is this blurred.
  const HALO_RADIUS = 6;
  const HALO_BLUR = 11;
  const HALO_TURN_MS = 4000;
  const HALO_STEPS = 12;
  const KINDS = Object.keys(COLORS);
  const OUTLINE = ['outline-width', 'outline-style', 'outline-color', 'outline-offset'];
  const MIN_SIZE = 10;
  const MIN_OPACITY = 0.7;
  const TEXT_TYPES = ['text', 'email', 'tel'];
  const CODE_TYPES = ['text', 'number', 'tel'];

  // Words are matched in English only. A word ends where a letter does, so
  // `sign_up-form` has the words `sign up` and `form`.
  const word = (pattern) => new RegExp(`(?<![a-z])(?:${pattern})(?![a-z])`);
  const SEP = '[\\s_-]?';
  const SIGNUP = word(`register|registration|sign${SEP}up|create${SEP}(?:an?${SEP}|your${SEP}|new${SEP})?account|join|new${SEP}account`);
  const SIGNIN = word(`sign${SEP}in|log${SEP}in|log${SEP}on`);
  const CHANGE = word(`change${SEP}(?:your${SEP})?password|(?:current|old|update)${SEP}password|password${SEP}change`);
  const SEARCH = word('search');
  const NEWSLETTER = word(`newsletter|subscribe|subscription|mailing${SEP}list`);
  const LOGIN = word(`user(?:${SEP}?name|${SEP}?id)?|log${SEP}in|sign${SEP}in|e?${SEP}mail|account|identifier`);
  const CODE = word(`otp|totp|2fa|mfa|tfa|one${SEP}time|(?:verification|security|authentication|auth|sms)${SEP}code|authenticator|two${SEP}(?:factor|step)|2${SEP}step`);
  const NOT_CODE = word(`postal|zip|post${SEP}code|promo|promotion|coupon|voucher|discount|gift|recovery|backup|referral|invite`);

  if (globalThis.kpaOutlines) {
    globalThis.kpaOutlines.restore();
  }

  function shadowRootOf(element) {
    if ('openOrClosedShadowRoot' in element) {
      return element.openOrClosedShadowRoot;
    }
    return chrome.dom ? chrome.dom.openOrClosedShadowRoot(element) : element.shadowRoot;
  }

  // The document of a frame of the page's own origin, which is the only kind
  // the browser lets the script into.
  function frameDocumentOf(element) {
    const isFrame = element.tagName === 'IFRAME' || element.tagName === 'FRAME';
    return isFrame ? element.contentDocument : null;
  }

  // The elements of the page in document order, the frames of its own origin
  // and the shadow roots, closed ones included, taken where they stand.
  function allElements() {
    const elements = [];
    const pending = [document];
    while (pending.length > 0) {
      const node = pending.pop();
      const inside = [];
      if (node.nodeType === Node.ELEMENT_NODE) {
        elements.push(node);
        inside.push(shadowRootOf(node), frameDocumentOf(node));
      }
      for (const child of node.children) {
        inside.push(child);
      }
      for (let i = inside.length - 1; i >= 0; i--) {
        if (inside[i]) {
          pending.push(inside[i]);
        }
      }
    }
    return elements;
  }

  function composedParent(element) {
    return element.parentElement || element.getRootNode().host || null;
  }

  function windowOf(element) {
    return element.ownerDocument.defaultView;
  }

  function hiddenByStyle(element) {
    for (let node = element; node; node = composedParent(node)) {
      const style = windowOf(node).getComputedStyle(node);
      if (style.display === 'none' || Number(style.opacity) < MIN_OPACITY) {
        return true;
      }
    }
    const { visibility } = windowOf(element).getComputedStyle(element);
    return visibility !== 'visible';
  }

  function isItsLabel(top, field) {
    const label = top && top.closest('label');
    return Boolean(label) && label.control === field;
  }

  // Whether the user can see the element: not hidden, big enough, and the
  // topmost element at its centre is it or its label. A field in a frame
  // counts only if the frame does.
  function isSeen(element) {
    if (hiddenByStyle(element)) {
      return false;
    }
    const rect = element.getBoundingClientRect();
    if (rect.width < MIN_SIZE || rect.height < MIN_SIZE) {
      return false;
    }
    const top = element.getRootNode().elementFromPoint(
      rect.left + rect.width / 2,
      rect.top + rect.height / 2,
    );
    if (top !== element && !isItsLabel(top, element)) {
      return false;
    }
    const frame = windowOf(element).frameElement;
    return frame === null || isSeen(frame);
  }

  function isUsable(input) {
    return !input.disabled && !input.readOnly && isSeen(input);
  }

  // What a field says about itself, as words: its name, id, placeholder,
  // label and accessible name.
  function wordsOf(parts) {
    return parts
      .filter(Boolean)
      .join(' ')
      .replace(/([a-z])([A-Z])/g, '$1 $2')
      .toLowerCase();
  }

  function fieldWords(input) {
    const labels = [...input.labels].map((label) => label.textContent);
    return wordsOf([
      input.getAttribute('name'),
      input.getAttribute('id'),
      input.getAttribute('placeholder'),
      input.getAttribute('aria-label'),
      ...labels,
    ]);
  }

  // A form's words: its id, name, class and action, the headings in it and
  // its submit buttons' text. Inputs outside any form have none.
  function formWords(form) {
    if (!form) {
      return '';
    }
    const submits = [...form.querySelectorAll('button, input[type="submit"]')]
      .filter((button) => button.type === 'submit')
      .map((button) => button.value || button.textContent);
    const headings = [...form.querySelectorAll('h1, h2, h3, h4, h5, h6')]
      .map((heading) => heading.textContent);
    return wordsOf([
      form.getAttribute('id'),
      form.getAttribute('name'),
      form.getAttribute('class'),
      form.getAttribute('action'),
      form.getAttribute('role'),
      ...headings,
      ...submits,
    ]);
  }

  function isMarked(input, token) {
    return (input.getAttribute('autocomplete') || '').toLowerCase().split(/\s+/).includes(token);
  }

  // The fields that take a one-time code: the one marked for it, a row of
  // four to eight one-character fields, or one that reads as a code.
  function codeFields(inputs) {
    const candidates = inputs.filter((input) => CODE_TYPES.includes(input.type));
    const row = candidates.filter((input) => input.maxLength === 1);
    const marked = candidates.find((input) => isMarked(input, 'one-time-code'));
    if (marked && !row.includes(marked)) {
      return [marked];
    }
    if (row.length >= 4 && row.length <= 8) {
      return row;
    }
    if (marked) {
      return [marked];
    }
    const reading = candidates.find((input) => {
      const words = fieldWords(input);
      return CODE.test(words) && !NOT_CODE.test(words);
    });
    return reading ? [reading] : [];
  }

  function nearestBefore(candidates, inputs, password) {
    const before = candidates.filter((input) => inputs.indexOf(input) < inputs.indexOf(password));
    return before.at(-1);
  }

  // The fields of a form with a password field. A sign-up form has none, a
  // change-password form its current password alone, a login form all.
  function planPasswordForm(inputs, passwords, words) {
    const newMarked = passwords.filter((input) => isMarked(input, 'new-password'));
    const currentMarked = passwords.filter((input) => isMarked(input, 'current-password'));
    const noneMarked = newMarked.length === 0 && currentMarked.length === 0;
    const readsChange = CHANGE.test(words);

    const signup = newMarked.length === passwords.length
      || (noneMarked && passwords.length === 2 && !readsChange)
      || (currentMarked.length === 0 && SIGNUP.test(words) && !SIGNIN.test(words));
    if (signup) {
      return { signup: true };
    }

    const password = currentMarked[0] || passwords[0];
    const change = (currentMarked.length > 0 && newMarked.length > 0)
      || (noneMarked && (passwords.length === 3 || (passwords.length === 2 && readsChange)));
    if (change) {
      return { password };
    }

    const totp = codeFields(inputs);
    const names = inputs.filter((input) => TEXT_TYPES.includes(input.type) && !totp.includes(input));
    const username = names.find((input) => isMarked(input, 'username'))
      || inputs.find((input) => isMarked(input, 'email'))
      || nearestBefore(names, inputs, password);
    return { username, password, totp };
  }

  // The first step of a sign-in split across pages: a code, or a username
  // alone in a form that isn't a search, a newsletter or a sign-up.
  function planPasswordlessForm(inputs, words) {
    const totp = codeFields(inputs);
    if (totp.length > 0) {
      return { totp };
    }
    const names = inputs.filter((input) => ['text', 'email'].includes(input.type));
    const allowed = (input) => {
      const own = `${words} ${fieldWords(input)}`;
      return !SEARCH.test(own) && !NEWSLETTER.test(own) && !SIGNUP.test(own);
    };
    const marked = names.find((input) => (isMarked(input, 'username') || isMarked(input, 'email')) && allowed(input));
    if (marked) {
      return { username: marked };
    }
    const reading = names.filter((input) => LOGIN.test(fieldWords(input)) && allowed(input));
    return reading.length === 1 ? { username: reading[0] } : {};
  }

  function planForm(inputs, words) {
    const passwords = inputs.filter((input) => input.type === 'password');
    return passwords.length > 0
      ? planPasswordForm(inputs, passwords, words)
      : planPasswordlessForm(inputs, words);
  }

  function fieldsOf(plan) {
    return KINDS.flatMap((kind) => [plan[kind] || []].flat().map((element) => ({ kind, element })));
  }

  // The input the user last focused, through frames and shadow roots.
  function focusedInput() {
    let root = document;
    for (;;) {
      const active = root.activeElement;
      const next = active && (shadowRootOf(active) || frameDocumentOf(active));
      if (!next) {
        return active;
      }
      root = next;
    }
  }

  // The forms of the page that have a usable field, each with the plan for
  // it. The inputs outside any form of a document count as one form.
  function plansOfPage() {
    const forms = new Map();
    for (const element of allElements()) {
      if (element.tagName === 'INPUT' && isUsable(element)) {
        const key = element.form || element.ownerDocument;
        forms.set(key, [...(forms.get(key) || []), element]);
      }
    }
    return [...forms].map(([key, inputs]) => ({
      inputs,
      plan: planForm(inputs, formWords(key.tagName === 'FORM' ? key : null)),
    }));
  }

  function choosePlan(plans) {
    const fills = (entry) => fieldsOf(entry.plan).length > 0;
    const focused = focusedInput();
    const focusedEntry = plans.find((entry) => entry.inputs.includes(focused));
    if (focusedEntry && (fills(focusedEntry) || focusedEntry.plan.signup)) {
      return focusedEntry.plan;
    }
    return (plans.find(fills) || plans.find((entry) => entry.plan.signup) || { plan: {} }).plan;
  }

  // The halo's shadow with its lights a `turn` of radians round: one of the
  // kind's colour, one of its accent and one between, a third of a turn apart.
  function haloShadow(kind, turn) {
    return [COLORS[kind], ACCENTS[kind], MIDS[kind]].map((color, i) => {
      const angle = turn + (i * 2 * Math.PI) / 3;
      const x = (HALO_RADIUS * Math.cos(angle)).toFixed(2);
      const y = (HALO_RADIUS * Math.sin(angle)).toFixed(2);
      return `${x}px ${y}px ${HALO_BLUR}px 2px ${color}${HALO_ALPHA}`;
    }).join(', ');
  }

  // A halo of three colours turning around the field, steady and in one colour
  // if the user asked for less motion. It is an animation of the field's
  // `box-shadow`, so the page's own style isn't touched and nothing moves in
  // the page; the ring set inline is what shows if the page overrides the
  // shadow or a parent clips it.
  function halo(element, kind) {
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      const steady = `0 0 ${HALO_BLUR}px 3px ${COLORS[kind]}${HALO_ALPHA}`;
      return element.animate([{ boxShadow: steady }], { duration: 1, fill: 'forwards' });
    }
    const frames = Array.from({ length: HALO_STEPS + 1 }, (_, step) => ({
      boxShadow: haloShadow(kind, (2 * Math.PI * step) / HALO_STEPS),
    }));
    return element.animate(frames, { duration: HALO_TURN_MS, iterations: Infinity, easing: 'linear' });
  }

  function outline(element, kind) {
    const saved = OUTLINE.map((property) => [
      property,
      element.style.getPropertyValue(property),
      element.style.getPropertyPriority(property),
    ]);
    const style = {
      'outline-width': '1px',
      'outline-style': 'solid',
      'outline-color': `${COLORS[kind]}${RING_ALPHA}`,
      'outline-offset': '-2px',
    };
    for (const [property, value] of Object.entries(style)) {
      element.style.setProperty(property, value, 'important');
    }
    return { element, kind, saved, animation: halo(element, kind) };
  }

  // What ends the outlines: the target, the event and whether it is listened
  // to in the capture phase.
  const ENDS_OUTLINES = [
    [window, 'focus', false],
    [window, 'pointerdown', true],
    [document, 'visibilitychange', false],
  ];

  function restore() {
    for (const [target, type, capture] of ENDS_OUTLINES) {
      target.removeEventListener(type, restore, capture);
    }
    for (const { element, saved, animation } of globalThis.kpaOutlines.entries) {
      animation.cancel();
      for (const [property, value, priority] of saved) {
        if (value === '') {
          element.style.removeProperty(property);
        } else {
          element.style.setProperty(property, value, priority);
        }
      }
    }
    globalThis.kpaOutlines.entries = [];
  }

  const plan = choosePlan(plansOfPage());
  const fields = fieldsOf(plan);
  globalThis.kpaFound = { fields, isUsable };
  globalThis.kpaOutlines = {
    entries: fields.map(({ element, kind }) => outline(element, kind)),
    restore,
  };
  for (const [target, type, capture] of ENDS_OUTLINES) {
    target.addEventListener(type, restore, capture);
  }
  return {
    signup: Boolean(plan.signup),
    fields: KINDS.filter((kind) => fields.some((field) => field.kind === kind))
      .map((kind) => ({ kind, color: COLORS[kind] })),
  };
})();
