import native from "node:tls";
import { checkConnection } from "./node-loopback.js";

export * from "node:tls";

export const connect = function (...args) {
  checkConnection(args[0], args.slice(1));
  return native.connect.apply(this, args);
};

export default {
  ...native,
  connect,
};
