import native from "node:net";
import { checkConnection } from "./node-loopback.js";

// Preserve the full Node namespace while replacing the named/default
// connection entry points. The bootstrap also patches Socket.prototype so
// constructors obtained through this namespace cannot bypass the guard.
export * from "node:net";

export const connect = function (...args) {
  checkConnection(args[0], args.slice(1));
  return native.connect.apply(this, args);
};

export const createConnection = function (...args) {
  checkConnection(args[0], args.slice(1));
  return native.createConnection.apply(this, args);
};

export default {
  ...native,
  connect,
  createConnection,
};
