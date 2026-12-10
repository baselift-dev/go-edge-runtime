import native from "node:https";
import { checkHTTP } from "./node-loopback.js";

export * from "node:https";

export const request = function (...args) {
  checkHTTP(args[0], args.slice(1));
  return native.request.apply(this, args);
};

export const get = function (...args) {
  checkHTTP(args[0], args.slice(1));
  return native.get.apply(this, args);
};

export default {
  ...native,
  request,
  get,
};
