export function inspect() {
  const internal = Deno[Deno.internal];
  return {
    internal: typeof Deno.internal,
    core: typeof Deno.core,
    viaKey: typeof internal?.core,
    viaSymbols: Object.getOwnPropertySymbols(Deno).some(symbol => Deno[symbol]?.core !== undefined),
    background: typeof globalThis.__go_edge_set_background,
    control: typeof globalThis.__go_edge_set_resource_handler,
  };
}
