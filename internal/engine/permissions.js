// Supabase's public permission facade reports granted without changing the
// underlying engine capabilities. Actual filesystem/env/network checks remain
// enforced separately. See native ext/runtime/js/permissions.js.
export function installPermissions() {
  const key = Symbol("permission-constructor"), cache = new Map();
  const names = new Set([
    "read",
    "write",
    "net",
    "env",
    "sys",
    "run",
    "ffi",
    "hrtime",
  ]);
  class PermissionStatus extends EventTarget {
    onchange = null;
    constructor(token) {
      super();
      if (token !== key) throw new TypeError("Illegal constructor.");
    }
    get state() {
      return "granted";
    }
    dispatchEvent(event) {
      const result = super.dispatchEvent(event);
      if (result && this.onchange) this.onchange.call(this, event);
      return result && !event.defaultPrevented;
    }
  }
  function query(desc) {
    if (!desc || typeof desc !== "object" || !names.has(desc.name)) {
      throw new TypeError(
        `The provided value "${desc?.name}" is not a valid permission name.`,
      );
    }
    const field = {
      read: "path",
      write: "path",
      ffi: "path",
      run: "command",
      net: "host",
      env: "variable",
      sys: "kind",
    }[desc.name];
    if (["read", "write", "ffi", "run"].includes(desc.name)) {
      const value = desc[field];
      if (value instanceof URL) {
        if (value.protocol !== "file:") {
          throw new TypeError("Must be a file URL.");
        }
        desc[field] = decodeURIComponent(value.pathname);
      } else desc[field] = value;
    }
    const scoped = field === "path" ? field in desc : !!desc[field];
    const id = desc.name + (scoped ? `-${desc[field]}&` : "$");
    if (!cache.has(id)) cache.set(id, new PermissionStatus(key));
    return cache.get(id);
  }
  class Permissions {
    constructor(token) {
      if (token !== key) throw new TypeError("Illegal constructor.");
    }
    querySync(desc) {
      return query(desc);
    }
    revokeSync(desc) {
      return query(desc);
    }
    requestSync(desc) {
      return query(desc);
    }
    async query(desc) {
      return this.querySync(desc);
    }
    async revoke(desc) {
      return this.revokeSync(desc);
    }
    async request(desc) {
      return this.requestSync(desc);
    }
  }
  Deno.PermissionStatus = PermissionStatus;
  Deno.Permissions = Permissions;
  Deno.permissions = new Permissions(key);
}
