const metadata = [];
Reflect.metadata = (key, value) => (_target, _name) => {
  metadata.push([
    key,
    Array.isArray(value) ? value.map((v) => v.name) : value.name,
  ]);
};
function mark() {}
class Example {
  @mark
  method(value: string): number {
    return value.length;
  }
}
function element(name, _props, ...children) {
  return { name, children };
}
const tree = <section>compiled</section>;
Deno.serve(() =>
  Response.json({
    metadata: metadata.sort(),
    tree,
    result: new Example().method("edge"),
  })
);
