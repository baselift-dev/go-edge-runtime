// Evaluation order is significant: runtime-init schedules the boundary before
// V8 starts the application graph. Export the real namespace as one value so
// bootstrap can retain default.fetch handling without rewriting user source.
import "./runtime-init.js";
import * as application from "go-edge-user-entry";
export default application;
