// Dynamic node builtin adapters use this trusted bootstrap guard. Bootstrap
// installs it before the user graph is evaluated; wrappers and bootstrap share
// this module's closure, so no guard object is exposed on the user global.
let guard;
export function installLoopbackGuard(value) {
  if (guard) throw new Error("Go Edge Runtime loopback guard is already installed");
  guard = Object.freeze(value);
}

function requireGuard() {
  if (!guard) throw new Error("Go Edge Runtime loopback guard is unavailable");
  return guard;
}

export function checkURL(value) {
  return requireGuard().url(value);
}

export function checkConnection(options, args = []) {
  return requireGuard().connection(options, args);
}

export function checkHTTP(input, args = []) {
  return requireGuard().http(input, args);
}
