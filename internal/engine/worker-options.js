// Public WorkerOptions conversion follows the pinned native serde_v8 boundary.
// The Go control protocol remains strict; unknown public fields are discarded.
// Exported helpers contain no mutable capabilities or worker state.
import { Buffer } from "node:buffer";
const core = Deno[Deno.internal].core;
const NativeTypeError = TypeError, NativeString = String, NativeBigInt = BigInt;
const isArray = Array.isArray, isView = ArrayBuffer.isView;
const stringify = JSON.stringify, trunc = Math.trunc;
const asUintN = BigInt.asUintN;
const uncurry = (fn) => Function.prototype.call.bind(fn);
const bigintString = uncurry(BigInt.prototype.toString);
const nativeStringObject = core.isStringObject, isProxy = core.isProxy;
const nativeMap = core.isMap, nativeArrayBuffer = core.isArrayBuffer;
const mapForEach = uncurry(Map.prototype.forEach);
const NativeWeakSet = WeakSet;
const weakHas = uncurry(WeakSet.prototype.has), weakAdd = uncurry(WeakSet.prototype.add), weakDelete = uncurry(WeakSet.prototype.delete);
const createObject = Object.create;
const bufferFrom = Buffer.from.bind(Buffer), bufferString = uncurry(Buffer.prototype.toString);
const NativeBytes = Uint8Array;
const maximum = 18446744073709551615n;
const fields = ["servicePath","envVars","noModuleCache","noNpm","forceCreate","allowRemoteModules","customModuleRoot","permissions","maybeEszip","maybeEntrypoint","maybeModuleCode","memoryLimitMb","lowMemoryMultiplier","workerTimeoutMs","cpuTimeSoftLimitMs","cpuTimeHardLimitMs","s3FsConfig","tmpFsConfig","otelConfig","context","staticPatterns","traceRateLimitOptions"];
const integers = new Set(["memoryLimitMb","lowMemoryMultiplier","workerTimeoutMs","cpuTimeSoftLimitMs","cpuTimeHardLimitMs"]);
const optionalStrings = new Set(["customModuleRoot","maybeEntrypoint","maybeModuleCode"]);
const has = uncurry(Set.prototype.has);

function repr(value) {
  if (value === null) return "null";
  if (isProxy(value)) return "Proxy";
  if (isArray(value)) return "array";
  const kind = typeof value;
  if (kind === "number") return "Number";
  if (kind === "boolean") return "Boolean";
  return kind === "object" ? "unknown" : kind;
}
function invalid(expected,value) {
  throw new NativeTypeError(`serde_v8 error: invalid type; expected: ${expected}, got: ${repr(value)}`);
}
function string(value) {
  if (typeof value === "string") return value;
  if (nativeStringObject(value)) return NativeString(value);
  return invalid("string",value);
}
function stringArray(value) {
  if (!isArray(value) || isProxy(value)) return invalid("array",value);
  let result="[";
  for(let i=0;i<value.length;i++){if(i)result+=",";result+=stringify(string(value[i]));}
  return result+"]";
}
function envArray(value) {
  if (!isArray(value) || isProxy(value)) return invalid("array",value);
  let result="[";
  for(let i=0;i<value.length;i++) {
    const entry=value[i];
    if (entry===null || (typeof entry!=="object" && typeof entry!=="function")) return invalid("object",entry);
    if (isArray(entry) && entry.length!==2) throw new NativeTypeError(`serde_v8 error: length mismatch, got: ${entry.length}, expected: 2`);
    if(i)result+=",";result+="["+stringify(string(entry[0]))+","+stringify(string(entry[1]))+"]";
  }
  return result+"]";
}
function integer(value) {
  if (typeof value==="bigint") return asUintN(64,value);
  if (typeof value!=="number") return invalid("integer",value);
  // Rust float-to-u64 casts saturate and truncate; V8 BigInt conversion wraps.
  if (!(value>0)) return 0n;
  if (value>=18446744073709551616) return maximum;
  return NativeBigInt(trunc(value));
}
// Nested serde structs project known fields and read them once, without
// invoking toJSON. Numeric conversion happens before the strict Go protocol.
const optional = type => ({optional:type});
const sequence = type => ({sequence:type});
const enumeration = values => ({enumeration:values});
const tmpSchema = {base:optional("string"),prefix:optional("string"),suffix:optional("string"),randomLen:optional("u64"),quota:optional("u64")};
const permissionSchema = {allow_all:optional("bool"),allow_env:optional(sequence("string")),deny_env:optional(sequence("string")),allow_net:optional(sequence("string")),deny_net:optional(sequence("string")),allow_ffi:optional(sequence("string")),deny_ffi:optional(sequence("string")),allow_read:optional(sequence("string")),deny_read:optional(sequence("string")),allow_run:optional(sequence("string")),deny_run:optional(sequence("string")),allow_sys:optional(sequence("string")),deny_sys:optional(sequence("string")),allow_write:optional(sequence("string")),deny_write:optional(sequence("string")),allow_import:optional(sequence("string"))};
const consoleModes = ["Ignore","Capture","Replace"], propagators = ["TraceContext","Baggage","None"];
const otelSchema = {tracing_enabled:{default:"bool"},metrics_enabled:{default:"bool"},console:{default:enumeration(consoleModes)},propagators:{default:sequence(enumeration(propagators))}};
const budgetSchema = {local:"u32",global:"u32"};
const ruleSchema = {matches:"string",ttl:"u64",budget:budgetSchema};
const rateSchema = {key:"string",rules:{default:sequence(ruleSchema)}};
const credentialSchema = {accessKeyId:"string",secretAccessKey:"string",sessionToken:optional("string"),expiresAfter:optional("u64")};
const retrySchema = {mode:enumeration(["standard","adaptive"]),maxAttempts:optional("u32"),initialBackoffSec:optional("u64"),maxBackoffSec:optional("u64"),reconnectMode:optional(enumeration(["reconnect_on_transient_error","reuse_all_connections"])),useStaticExponentialBase:optional("bool")};
const s3Schema = {appName:optional("string"),endpointUrl:optional("string"),region:optional("string"),credentials:credentialSchema,forcePathStyle:optional("bool"),retryConfig:optional(retrySchema)};
const schemas = {tmpFsConfig:tmpSchema,permissions:permissionSchema,otelConfig:otelSchema,traceRateLimitOptions:rateSchema,s3FsConfig:s3Schema};
const schemaKeys = Object.keys;
const owns = uncurry(Object.prototype.hasOwnProperty);
const ownNames = Object.getOwnPropertyNames;
function struct(value,schema) {
  if(value===null || (typeof value!=="object" && typeof value!=="function"))return invalid("object",value);
  const fields=schemaKeys(schema);let result="{";
  for(let i=0;i<fields.length;i++) {
    const key=fields[i],type=schema[key],child=value[key];
    if(child===undefined) {
      if(owns(type,"optional") || owns(type,"default"))continue;
      throw new NativeTypeError(`missing field \`${key}\``);
    }
    const encoded=typed(child,type);
    if(result!=="{")result+=",";
    result+=stringify(key)+":"+encoded;
  }
  return result+"}";
}
function typed(value,type) {
  if(type==="string")return stringify(string(value));
  if(type==="bool")return value===true?"true":"false";
  if(type==="u64")return bigintString(integer(value));
  if(type==="u32") {
    if(typeof value==="bigint")return bigintString(asUintN(32,value));
    if(typeof value!=="number")return invalid("integer",value);
    return !(value>0)?"0":value>=4294967295?"4294967295":bigintString(NativeBigInt(trunc(value)));
  }
  if(owns(type,"optional"))return value===null?"null":typed(value,type.optional);
  if(owns(type,"default"))return typed(value,type.default);
  if(owns(type,"sequence")) {
    if(!isArray(value) || isProxy(value))return invalid("array",value);
    let result="[";
    for(let i=0;i<value.length;i++){if(i)result+=",";result+=typed(value[i],type.sequence);}
    return result+"]";
  }
  if(owns(type,"enumeration")) {
    let tag=value;
    if(typeof value!=="string" && !nativeStringObject(value)) {
      if(value===null || (typeof value!=="object" && typeof value!=="function"))return invalid("enum",value);
      const keys=ownNames(value);
      if(keys.length!==1)throw new NativeTypeError(`serde_v8 error: length mismatch, got: ${keys.length}, expected: 1`);
      tag=keys[0];void value[tag];
    }
    tag=string(tag);const allowed=type.enumeration;
    for(let i=0;i<allowed.length;i++)if(tag===allowed[i])return stringify(tag);
    if(allowed.length===2)throw new NativeTypeError("unknown variant `"+tag+"`, expected `"+allowed[0]+"` or `"+allowed[1]+"`");
    let expected="";
    for(let i=0;i<allowed.length;i++){if(i)expected+=", ";expected+="`"+allowed[i]+"`";}
    throw new NativeTypeError(`unknown variant \`${tag}\`, expected one of ${expected}`);
  }
  return struct(value,type);
}

// Context is a serde_json map, not a JSON.stringify input. Native serde_v8
// visits enumerable own string keys (including unknown fields), skips undefined
// object values, and snapshots genuine Map entries before deserializing them.
function contextMap(value,seen) {
  if(value===null || (typeof value!=="object" && typeof value!=="function"))return invalid("object",value);
  if(weakHas(seen,value))throw new NativeTypeError("Cyclic worker context is not supported");
  weakAdd(seen,value);
  try {
    let result="{";
    if(nativeMap(value)) {
      const pairs=createObject(null);let length=0;
      mapForEach(value,(child,key)=>{pairs[length++]=key;pairs[length++]=child;});
      for(let i=0;i<length;i+=2) {
        const key=string(pairs[i]),child=contextValue(pairs[i+1],seen);
        if(result!=="{")result+=",";
        result+=stringify(key)+":"+child;
      }
    } else {
      const keys=schemaKeys(value);
      for(let i=0;i<keys.length;i++) {
        const key=keys[i],child=value[key];
        if(child===undefined)continue;
        const encoded=contextValue(child,seen);
        if(result!=="{")result+=",";
        result+=stringify(key)+":"+encoded;
      }
    }
    return result+"}";
  } finally {weakDelete(seen,value);}
}
function contextValue(value,seen) {
  if(value==null)return "null";
  const kind=typeof value;
  if(kind==="string" || kind==="number" || kind==="boolean")return stringify(value);
  if(kind==="bigint" || kind==="symbol")throw new NativeTypeError("serde_v8 error: unsupported type");
  if(isView(value) || nativeArrayBuffer(value))throw new NativeTypeError("invalid type: byte array, expected any valid JSON value");
  if(isArray(value) && !isProxy(value)) {
    if(weakHas(seen,value))throw new NativeTypeError("Cyclic worker context is not supported");
    weakAdd(seen,value);
    try {
      let result="[";const length=value.length;
      for(let i=0;i<length;i++){if(i)result+=",";result+=contextValue(value[i],seen);}
      return result+"]";
    } finally {weakDelete(seen,value);}
  }
  return contextMap(value,seen);
}

export function readyWorkerOptions(options) {
  const ready={noModuleCache:false,envVars:[],forceCreate:false,allowRemoteModules:true,customModuleRoot:"",maybeEszip:null,maybeEntrypoint:null,maybeModuleCode:null,...options};
  if (!ready.maybeEszip && (!ready.servicePath || ready.servicePath==="")) throw new NativeTypeError("service path must be defined");
  return ready;
}
export function serializeWorkerOptions(ready) {
  let result="{";
  for(let i=0;i<fields.length;i++) {
    const key=fields[i];let value=ready[key];
    if(value===undefined) {
      if(key==="servicePath" || key==="envVars" || key==="noModuleCache" || key==="forceCreate" || key==="allowRemoteModules")throw new NativeTypeError(`missing field \`${key}\``);
      continue;
    }
    let encoded;
    if(key==="envVars") encoded=envArray(value);
    else if(key==="staticPatterns") encoded=stringArray(value);
    else if(has(integers,key) && value!==null) encoded=bigintString(integer(value));
    else if(owns(schemas,key) && value!==null) encoded=struct(value,schemas[key]);
    else if(key==="context" && value!==null) encoded=contextMap(value,new NativeWeakSet());
    else {
      if(key==="servicePath")value=string(value);
      else if(key==="noModuleCache" || key==="forceCreate" || key==="allowRemoteModules")value=value===true;
      else if(key==="noNpm" && value!==null)value=value===true;
      else if(has(optionalStrings,key) && value!==null)value=string(value);
      else if(key==="maybeEszip" && value!==null) {
        if(isView(value)) value=new NativeBytes(value.buffer,value.byteOffset,value.byteLength);
        else if(core.isAnyArrayBuffer(value))value=new NativeBytes(value);
        else return invalid("buffer",value);
        value=bufferString(bufferFrom(value),"base64");
      }
      encoded=stringify(value);
    }
    if(result!=="{")result+=",";
    result+=stringify(key)+":"+encoded;
  }
  return result+"}";
}
