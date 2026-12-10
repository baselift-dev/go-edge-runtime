// Independent engine adapter. Only serialized observations cross into Go;
// exporter endpoints, authentication headers and resource ownership stay in Go.
import { primordials as p } from "./telemetry-primordials.js";
const internal = Deno[Deno.internal];
export const Console = internal.Console;
const nativeCore = internal.core;
const NativePromise = Promise;
const nativeSetTimeout = setTimeout;
const unrefTimer = Deno.unrefTimer;
const now = performance.now.bind(performance);
const origin = performance.timeOrigin;
const random = crypto.getRandomValues.bind(crypto);
const stringify = JSON.stringify;
const BigIntAsIntN = BigInt.asIntN;
const Uint8 = Uint8Array;
const finite = Number.isFinite;
const round = Math.round;
const safeGet = p.uncurryThis(WeakMap.prototype.get);
const safeSet = p.uncurryThis(WeakMap.prototype.set);
const spanStates = new WeakMap();
const meterStates = new WeakMap();
const tracerStates = new WeakMap();
const instrumentStates = new WeakMap();
let initialized = false, send, options, observing = true;
export const promiseTry = (fn, ...args) => new NativePromise(resolve => resolve(p.ReflectApply(fn, undefined, args)));
export const core = Object.freeze({
  AsyncVariable: nativeCore.AsyncVariable,
  getAsyncContext: nativeCore.getAsyncContext,
  setAsyncContext: nativeCore.setAsyncContext,
  propNonEnumerable: nativeCore.propNonEnumerable,
  // Our observation promises use unreferenced timers rather than Deno ops.
  unrefOpPromise() {},
  wrapConsole(original, capture) {
    for (const key of p.ObjectKeys(capture)) {
      const before = original[key], after = capture[key];
      if (typeof before === "function" && typeof after === "function") {
        original[key] = (...args) => {
          p.ReflectApply(before, original, args);
          p.ReflectApply(after, capture, args);
        };
      }
    }
  },
});
export function initializeTelemetryOps(config, emit) {
  if (initialized) throw new TypeError("Telemetry has already been initialized");
  initialized = true;
  options = {...config};
  send = emit;
}
function emit(signal, scope, record) {
  if (!send || !options.export_enabled) return;
  const data = {__proto__: null, signal, scope, record};
  // Keep private stdout frames below the Go scanner limit, even for large
  // application attributes. No exporter secrets enter these values.
  if (stringify(data).length <= 512 * 1024) send({type: "telemetry", data});
}
function timestamp(ms) {
  if (ms === undefined || Number.isNaN(ms)) ms = origin + now();
  if (typeof ms !== "number" || !finite(ms) || ms < 0) throw new Error("invalid span time");
  return String(BigInt(round(ms * 1e6)));
}
function id(bytes) {
  const data = new Uint8(bytes);
  random(data);
  let result = "";
  for (let i = 0; i < bytes; i++) result += p.NumberPrototypeToString(data[i], 16).padStart(2, "0");
  return result;
}
function validID(value, bytes) {
  if (value instanceof Uint8 && value.length === bytes) {
    let result = "";
    for (let i = 0; i < bytes; i++) result += p.NumberPrototypeToString(value[i], 16).padStart(2, "0");
    value = result;
  }
  if (typeof value !== "string" || value.length !== bytes * 2 || !/^[0-9a-f]+$/i.test(value) || /^0+$/.test(value)) return;
  return value.toLowerCase();
}
function attr(key, value) {
  if (typeof key !== "string") return;
  let v;
  switch (typeof value) {
    case "string": v = {__proto__: null, stringValue: value}; break;
    case "boolean": v = {__proto__: null, boolValue: value}; break;
    case "number": v = {__proto__: null, doubleValue: finite(value) ? value : String(value)}; break;
    case "bigint": v = {__proto__: null, intValue: String(BigIntAsIntN(64, value))}; break;
    default: return; // Native currently drops array/object attributes.
  }
  return {__proto__: null, key, value: v};
}
function scope(name, version, schemaUrl) {
  if (typeof name !== "string" || (version != null && typeof version !== "string") || (schemaUrl != null && typeof schemaUrl !== "string")) throw new TypeError("Expected a string");
  return {__proto__: null, name, version: version ?? "", schemaUrl: schemaUrl ?? ""};
}
export class OtelTracer {
  constructor(name, version, schemaUrl) { safeSet(tracerStates, this, scope(name, version, schemaUrl)); }
  static builtin() { return new OtelTracer("deno", "2.1.4"); }
  startSpan(parent, name, kind, time) {
    const state = safeGet(spanStates, parent);
    return makeSpan(safeGet(tracerStates, this), state?.record.traceId, state?.record.spanId, name, kind, time);
  }
  startSpanForeign(trace, parent, name, kind, time) {
    trace = validID(trace, 16); parent = validID(parent, 8);
    if (!trace) throw new Error("invalid trace id");
    if (!parent) throw new Error("invalid span id");
    return makeSpan(safeGet(tracerStates, this), trace, parent, name, kind, time);
  }
}
const constructorKey = {};
function makeSpan(instrumentation, trace, parent, name, kind, time) {
  if (typeof name !== "string") throw new TypeError("Expected a string");
  if (![0,1,2,3,4].includes(kind)) throw new Error("invalid span kind");
  const record = {__proto__: null, name, traceId: trace ?? id(16), spanId: id(8), parentSpanId: parent ?? "", kind: kind + 1, flags: 1,
    startTimeUnixNano: timestamp(time), attributes: [], droppedAttributesCount: 0, events: [], droppedEventsCount: 0, links: [], status: {code: 0}};
  return new OtelSpan(constructorKey, {scope: instrumentation, record, ended: false});
}
export class OtelSpan {
  constructor(key, state) {
    if (key !== constructorKey) throw new Error("OtelSpan cannot be constructed.");
    safeSet(spanStates, this, state);
  }
  spanContext() {
    const r = safeGet(spanStates, this).record;
    return {traceId: r.traceId, spanId: r.spanId, traceFlags: 1};
  }
  setStatus(code, message) {
    const s = safeGet(spanStates, this);
    if (s.ended) return;
    if (![0,1,2].includes(code)) throw new Error("invalid span status code");
    s.record.status = {__proto__: null, code, message: code === 2 ? String(message) : ""};
  }
  dropEvent() { const s = safeGet(spanStates, this); if (!s.ended) s.record.droppedEventsCount++; }
  end(time) {
    const s = safeGet(spanStates, this);
    if (s.ended) return;
    s.ended = true;
    s.record.endTimeUnixNano = timestamp(time);
    if (options?.tracing_enabled || options?.kind === "event") emit("traces", s.scope, s.record);
  }
}
function spanAttrs(span, ...kvs) {
  const s = safeGet(spanStates, span);
  if (!s || s.ended) return;
  for (let i = 0; i < kvs.length; i += 2) {
    const a = attr(kvs[i], kvs[i+1]);
    if (a) p.ArrayPrototypePush(s.record.attributes, a); else s.record.droppedAttributesCount++;
  }
}
export const op_otel_span_attribute1 = spanAttrs;
export const op_otel_span_attribute2 = spanAttrs;
export const op_otel_span_attribute3 = spanAttrs;
export function op_otel_span_update_name(span, name) {
  const s = safeGet(spanStates, span);
  if (s && !s.ended && typeof name === "string") s.record.name = name;
}
export function op_otel_span_add_link(span, trace, id, flags, remote, dropped) {
  trace = validID(trace, 16); id = validID(id, 8);
  if (!trace || !id) return false;
  const s = safeGet(spanStates, span);
  if (s && !s.ended) p.ArrayPrototypePush(s.record.links, {__proto__: null, traceId: trace, spanId: id, flags: flags | (remote ? 0x300 : 0x100), attributes: [], droppedAttributesCount: dropped});
  return true;
}
export function op_otel_log(message, level, span) {
  const r = safeGet(spanStates, span)?.record;
  op_otel_log_foreign(message, level, r?.traceId ?? "", r?.spanId ?? "", r?.flags ?? 0);
}
export function op_otel_log_foreign(message, level, trace, span, flags) {
  if (typeof message !== "string" || options?.console === "Ignore") return;
  const n = level <= 0 ? 0 : level >= 3 ? 3 : level;
  const r = {__proto__: null, observedTimeUnixNano: timestamp(), severityNumber: [5,9,13,17][n], severityText: ["DEBUG","INFO","WARN","ERROR"][n], body: {__proto__: null, stringValue: message}, attributes: []};
  if (validID(trace,16) && validID(span,8)) { r.traceId = trace; r.spanId = span; r.flags = flags; }
  emit("logs", scope("deno"), r);
}
export class OtelMeter {
  constructor(name, version, schemaUrl) { safeSet(meterStates, this, scope(name, version, schemaUrl)); }
  createCounter(...args) { return instrument(this, "counter", args); }
  createUpDownCounter(...args) { return instrument(this, "updown", args); }
  createGauge(...args) { return instrument(this, "gauge", args); }
  createHistogram(...args) { return instrument(this, "histogram", args); }
  createObservableCounter(...args) { return instrument(this, "observableCounter", args); }
  createObservableUpDownCounter(...args) { return instrument(this, "observableUpdown", args); }
  createObservableGauge(...args) { return instrument(this, "observableGauge", args); }
}
function instrument(meter, kind, [name, description, unit, bounds]) {
  if (typeof name !== "string" || (description != null && typeof description !== "string") || (unit != null && typeof unit !== "string")) throw new TypeError("Expected a string");
  const value = Object.create(null);
  if (bounds !== undefined && (!Array.isArray(bounds) || bounds.some((n, i) => !finite(n) || (i && n <= bounds[i-1])))) throw new TypeError("invalid histogram boundaries");
  safeSet(instrumentStates, value, {scope: safeGet(meterStates, meter), kind, name, description: description ?? "", unit: unit ?? "", bounds: bounds?.slice(), pending: []});
  return value;
}
function metricRecord(instrument, value, ...kvs) {
  const i = safeGet(instrumentStates, instrument);
  if (!i || !options?.metrics_enabled || typeof value !== "number" || !finite(value)) return;
  metricAttributes(instrument, value, ...kvs);
  const attributes = i.pending;
  i.pending = [];
  emit("metrics", i.scope, {__proto__: null, kind: i.kind, name: i.name, description: i.description, unit: i.unit, bounds: i.bounds, value, attributes, timeUnixNano: timestamp()});
}
function metricAttributes(instrument, _value, ...kvs) {
  const s = safeGet(instrumentStates, instrument);
  if (!s) return;
  for (let i = 0; i < kvs.length; i += 2) {
    const a = attr(kvs[i], kvs[i+1]);
    if (a) p.ArrayPrototypePush(s.pending, a);
  }
}
export const op_otel_metric_attribute3 = metricAttributes;
export const op_otel_metric_record0 = metricRecord;
export const op_otel_metric_record1 = metricRecord;
export const op_otel_metric_record2 = metricRecord;
export const op_otel_metric_record3 = metricRecord;
export const op_otel_metric_observable_record0 = metricRecord;
export const op_otel_metric_observable_record1 = metricRecord;
export const op_otel_metric_observable_record2 = metricRecord;
export const op_otel_metric_observable_record3 = metricRecord;
export function op_otel_metric_wait_to_observe() {
  return new NativePromise(resolve => {
    const timer = nativeSetTimeout(() => resolve(observing), options?.metric_interval ?? 60000);
    unrefTimer(timer);
  });
}
export function op_otel_metric_observation_done() {}
export function stopObserving() { observing = false; }
