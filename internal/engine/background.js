// Track native promises without assimilating thenables or invoking .then,
// constructor or Symbol.species. Deno composes this hook with its existing
// Node/async-context hooks. The initialized closure stays inside the bootstrap.
const core = Deno[Deno.internal].core;
const NativePromise = Promise;
const NativeSet = Set;
const uncurry = (fn) => Function.prototype.call.bind(fn);
const hasInstance = uncurry(Function.prototype[Symbol.hasInstance]);
const add = uncurry(Set.prototype.add);
const remove = uncurry(Set.prototype.delete);
const forEach = uncurry(Set.prototype.forEach);
const size = uncurry(Object.getOwnPropertyDescriptor(Set.prototype, "size").get);
const isPromise = core.isPromise;
const details = core.getPromiseDetails;
const installHook = core.setPromiseHooks;
const freeze = Object.freeze;
let initialized = false;

export function initializeBackgroundTasks(enabled, publish) {
  if (initialized) throw new TypeError("Background tasks have already been initialized");
  initialized = true;
  const pending = new NativeSet();
  let waiters = new NativeSet();
  if (publish) publish(0);
  if (enabled) installHook(null, null, null, (promise) => {
    if (!remove(pending, promise)) return;
    if (publish) publish(size(pending));
    if (size(pending) !== 0) return;
    const completed = waiters;
    waiters = new NativeSet();
    forEach(completed, (resolve) => resolve());
  });
  return freeze({
    waitUntil(value) {
      // Native counts duplicate/already-settled promises and Promise proxies
      // as unresolved forever. Deliberately fix those observed retention bugs.
      if (enabled && hasInstance(NativePromise, value) && isPromise(value) && details(value)[0] === 0) {
        add(pending, value);
        if (publish) publish(size(pending));
      }
      return value;
    },
    isIdle() { return size(pending) === 0; },
    async drain() {
      while (size(pending) !== 0) {
        await new NativePromise((resolve) => add(waiters, resolve));
      }
    },
  });
}
