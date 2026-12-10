import native from "node:http2";
import { checkURL } from "./node-loopback.js";

export * from "node:http2";

export const connect = function (...args) {
  checkURL(args[0]);
  return native.connect.apply(this, args);
};

export default {
  ...native,
  connect,
};
