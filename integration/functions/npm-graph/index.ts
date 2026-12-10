import debug from "npm:debug@4.3.4";
import ms from "npm:ms@2.1.3";
import oldMs from "npm:ms@2.0.0";
const logger = debug("edge-graph");
Deno.serve(() => Response.json({duration:ms("2h"),oldDuration:oldMs("2h"),namespace:logger.namespace,enabled:logger.enabled}));
