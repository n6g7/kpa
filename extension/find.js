// Finds the fields a pick would fill in the page the tab shows, and outlines
// them: a faint ring in the kind's colour, and a halo of three colours turning
// around it. Injected into the tab's top frame, in the extension's isolated
// world, after finder.js, which does the finding. Its value is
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
  const { KINDS, plansOfPage, choosePlan, fieldsOf, isUsable } = globalThis.kpaFinder;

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
  const OUTLINE = ['outline-width', 'outline-style', 'outline-color', 'outline-offset'];

  if (globalThis.kpaOutlines) {
    globalThis.kpaOutlines.restore();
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
