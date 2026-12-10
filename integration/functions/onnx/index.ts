const ort = globalThis[Symbol.for("onnxruntime")];
Deno.serve(async (req) => {
  const url = new URL(req.url),
    kind = url.searchParams.get("type") ?? "float32";
  if (url.searchParams.has("invalid")) {
    const errors = {};
    for (
      const [name, fn] of Object.entries({
        unsupported: () => new ort.Tensor("missing", [], [0]),
        model: () =>
          ort.InferenceSession.create(new TextEncoder().encode("not a model")),
      })
    ) {
      try {
        await fn();
        errors[name] = "accepted";
      } catch (e) {
        errors[name] = { name: e.name, message: e.message };
      }
    }
    return Response.json(errors);
  }
  const bytes = url.searchParams.has("remote")
    ? new TextEncoder().encode(
      "http://127.0.0.1:9000/_internal/onnx-model/" + kind,
    )
    : await Deno.readFile("models/" + kind + ".onnx");
  const session = await ort.InferenceSession.create(bytes),
    again = await ort.InferenceSession.create(bytes);
  if (url.searchParams.has("ids")) {
    return Response.json({ id: session.sessionId, again: again.sessionId });
  }
  const data = kind === "int64"
    ? [1n, 2n, 3n]
    : kind === "string-cast"
    ? ["1.25", "2.5", "-3"]
    : [1, 2, 3];
  const type = kind === "string-cast" ? "string" : kind;
  const x = new ort.Tensor(type, data, [3]);
  const inputs = kind === "string-cast" ? { x } : {
    x,
    y: new ort.Tensor(type, kind === "int64" ? [4n, 5n, 6n] : [4, 5, 6], [3]),
  };
  if (url.searchParams.has("shape")) inputs.x.dims = [4];
  try {
    const outputs = await session.run(inputs), tensor = outputs.output;
    return Response.json({
      sameSession: session.sessionId === again.sessionId,
      inputs: session.inputNames,
      outputs: session.outputNames,
      type: tensor.type,
      dims: tensor.dims,
      size: tensor.size,
      data: Array.from(
        tensor.data,
        (v) => typeof v === "bigint" ? v.toString() : v,
      ),
      inputDataType: x.data.ty,
      inputSize: x.size,
    });
  } catch (e) {
    return Response.json({ name: e.name, message: e.message });
  }
});
