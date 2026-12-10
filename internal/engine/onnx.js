import { Buffer } from "node:buffer";
let installed = false;
export function installONNX(call) {
  if (installed) throw new Error("ONNX is already initialized");
  installed = true;
  const arrays = Object.freeze({
    float32: Float32Array,
    float64: Float64Array,
    int8: Int8Array,
    uint8: Uint8Array,
    int16: Int16Array,
    uint16: Uint16Array,
    int32: Int32Array,
    uint32: Uint32Array,
    int64: BigInt64Array,
    uint64: BigUint64Array,
    bool: Uint8Array,
  });
  class Tensor {
    constructor(type, data, dims) {
      if (type !== "string" && !Object.hasOwn(arrays, type)) {
        throw new Error(`Unsupported type: ${type}`);
      }
      const value = type === "string"
        ? Array.from(data)
        : data instanceof arrays[type]
        ? data
        : new arrays[type](data);
      this.type = type;
      this.data = { ty: type, c: value };
      this.dims = dims;
      this.size = value.length;
    }
  }
  class InferenceSession {
    constructor(info) {
      Object.assign(this, info);
    }
    async run(inputs) {
      const encoded = {};
      for (const [name, input] of Object.entries(inputs)) {
        const tensor = new Tensor(
          input.type,
          input.data?.c ?? input.data,
          input.dims,
        );
        encoded[name] = { type: tensor.type, dims: tensor.dims };
        if (tensor.type === "string") encoded[name].strings = tensor.data.c;
        else {
          const data = tensor.data.c;
          encoded[name].data = Buffer.from(
            data.buffer,
            data.byteOffset,
            data.byteLength,
          ).toString("base64");
        }
      }
      const outputs = await call("/onnx/run", {
        sessionId: this.sessionId,
        inputs: encoded,
      });
      const result = {};
      for (const [name, out] of Object.entries(outputs)) {
        const bytes = Buffer.from(out.data ?? "", "base64");
        const tensor = new Tensor(
          out.type,
          bytes.buffer.slice(
            bytes.byteOffset,
            bytes.byteOffset + bytes.byteLength,
          ),
          out.dims,
        );
        result[name] = new Proxy(tensor, {
          get(target, key) {
            return key === "data" ? target.data.c : target[key];
          },
        });
      }
      return result;
    }
  }
  globalThis[Symbol.for("onnxruntime")] = {
    Tensor,
    env: {},
    InferenceSession: {
      async create(model) {
        if (!(model instanceof Uint8Array)) {
          throw new TypeError(
            "ONNX model must be a Uint8Array",
          );
        }
        return new InferenceSession(await call("/onnx/session", model));
      },
    },
  };
}
