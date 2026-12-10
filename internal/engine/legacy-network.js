// Native legacy listeners are virtual HTTP endpoints, not raw TCP sockets.
// Keep the real Deno resource IDs inside the trusted bootstrap. Native panics
// on raw read/write/shutdown; Go rejects those operations without exposing the
// authenticated HTTP transport or reproducing that process crash.
const core = Deno[Deno.internal].core;
const nativeListen = Deno.listen;
const close = core.close, tryClose = core.tryClose;
const ridSymbol = core.internalRidSymbol;
const NativeTypeError = TypeError, NativeRangeError = RangeError;
const NotSupported = Deno.errors.NotSupported, BadResource = Deno.errors.BadResource;
const toNumber = Number, integer = Number.isInteger, nan = Number.isNaN;
const create = Object.create, define = Object.defineProperty;
const NativeWeakMap = WeakMap;
const uncurry = (fn) => Function.prototype.call.bind(fn);
const weakGet = uncurry(WeakMap.prototype.get), weakSet = uncurry(WeakMap.prototype.set);
const resolve = Promise.resolve.bind(Promise);
const asyncIterator = Symbol.asyncIterator, dispose = Symbol.dispose;
let initialized = false;

export function initializeLegacyNetwork(emit) {
  if (initialized) throw new NativeTypeError("Legacy network already initialized");
  initialized = true;
  // Snapshot Listener operations before application code can mutate shared
  // Deno prototypes. Core removes the raw network ops from its public table.
  const probe = nativeListen({hostname:"127.0.0.1",port:0});
  const listenerPrototype = Object.getPrototypeOf(probe);
  const acceptListener = uncurry(listenerPrototype.accept);
  const refListener = uncurry(listenerPrototype.ref), unrefListener = uncurry(listenerPrototype.unref);
  const listenerAddr = uncurry(Object.getOwnPropertyDescriptor(listenerPrototype,"addr").get);
  close(probe[ridSymbol]);
  const connections = new NativeWeakMap();
  const key = create(null);
  let publicRID = 1000000000;
  const address = port => ({hostname:"0.0.0.0", port, transport:"tcp"});
  class TcpConn {
    #rid;
    #local = address(9999);
    #remote = address(8888);
    constructor(token,rid) {
      if(token!==key)throw new NativeTypeError("Illegal constructor.");
      this.#rid = rid;
      const raw = create(null);
      define(raw,ridSymbol,{value:rid});
      raw.localAddr = this.#local;raw.remoteAddr = this.#remote;
      weakSet(connections,this,raw);
    }
    get localAddr(){return this.#local;}
    get remoteAddr(){return this.#remote;}
    async read(buffer){if(buffer.length===0)return 0;throw new NotSupported("Raw reads are not supported on a worker HTTP connection");}
    async write(){throw new NotSupported("Raw writes are not supported on a worker HTTP connection");}
    async closeWrite(){throw new NotSupported("Raw shutdown is not supported on a worker HTTP connection");}
    get readable(){throw new NotSupported("Raw reads are not supported on a worker HTTP connection");}
    get writable(){throw new NotSupported("Raw writes are not supported on a worker HTTP connection");}
    close(){close(this.#rid);}
    [dispose](){tryClose(this.#rid);}
    ref(){}
    unref(){}
    setNoDelay(){throw new BadResource("Bad resource ID");}
    setKeepAlive(){throw new BadResource("Bad resource ID");}
  }
  class Listener {
    #rid;
    #addr = address(9999);
    #listener;
    constructor(token,listener){if(token!==key)throw new NativeTypeError("Illegal constructor.");this.#listener=listener;this.#rid=listener[ridSymbol];}
    get addr(){return this.#addr;}
    async accept(){const connection=await acceptListener(this.#listener);return new TcpConn(key,connection[ridSymbol]);}
    async next(){
      try{return {value:await this.accept(),done:false};}
      catch(error){if(error instanceof BadResource || error?.name==="Interrupted")return {value:undefined,done:true};throw error;}
    }
    return(value){close(this.#rid);return resolve({value,done:true});}
    [asyncIterator](){return this;}
    close(){close(this.#rid);}
    [dispose](){tryClose(this.#rid);}
    ref(){refListener(this.#listener);}
    unref(){unrefListener(this.#listener);}
  }
  class HttpConn {
    #next;
    #close;
    #rid = publicRID++;
    constructor(token,next,close){if(token!==key)throw new NativeTypeError("Illegal constructor.");this.#next=next;this.#close=close;}
    get rid(){return this.#rid;}
    nextRequest(){return this.#next();}
    close(){return this.#close();}
    [dispose](){return this.#close();}
    async next(){const value=await this.#next();return {value:value??undefined,done:value===null};}
    [asyncIterator](){return this;}
    return(value){this.#close();return resolve({value,done:true});}
  }
  return {
    wrapHTTP(next,close){return new HttpConn(key,next,close);},
    listen(options){
      const transport=options.transport??"tcp";
      if(transport!=="tcp")throw new NotSupported("Operation not supported");
      const value=options.port;
      if(typeof value!=="number" && typeof value!=="string")throw new NativeTypeError(`Invalid port (expected number): ${value}`);
      if(value==="")throw new NativeTypeError("Invalid port: ''");
      const port=toNumber(value);
      if(!integer(port))throw new NativeTypeError(nan(port)&&!nan(value)?`Invalid port: '${value}'`:`Invalid port: ${port}`);
      if(port<0 || port>65535)throw new NativeRangeError(`Invalid port (out of range): ${port}`);
      const raw=nativeListen({hostname:"127.0.0.1",port:0});
      const addr=listenerAddr(raw);
      // Original accept reads this.addr. Shield it from prototype replacement.
      define(raw,"addr",{value:addr});
      emit({type:"ready",port:addr.port});
      return new Listener(key,raw);
    },
    unwrap(connection){return weakGet(connections,connection)??connection;},
  };
}
