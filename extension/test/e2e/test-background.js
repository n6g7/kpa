// Part of the test extension only: Chromium's background is one service
// worker script, so the test's is this, which loads the shipped background and
// then the hook. (Firefox lists both scripts in its manifest.)
importScripts('background.js', 'hook.js');
