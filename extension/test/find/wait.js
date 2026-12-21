// Waits for a browser to answer.

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// Calls `attempt` every `interval` ms until it returns something other than
// `undefined`, and returns that. A try that throws is tried again. If
// `timeout` ms pass first, rejects with `what` never answering, and the last
// error if there was one. `gone` is called before each try and returns a
// message if the browser is dead, which ends the wait.
async function waitUntil(attempt, { what, timeout = 30000, interval = 100, gone = () => null }) {
  const deadline = Date.now() + timeout;
  let last;
  const lastTry = () => (last ? ` (last try: ${last.message})` : '');
  for (;;) {
    const dead = gone();
    if (dead) {
      throw new Error(`${what} ${dead}${lastTry()}`);
    }
    try {
      const value = await attempt();
      if (value !== undefined) {
        return value;
      }
    } catch (error) {
      last = error;
    }
    if (Date.now() >= deadline) {
      throw new Error(`${what} never answered in ${timeout / 1000}s${lastTry()}`);
    }
    await sleep(interval);
  }
}

module.exports = { waitUntil };
