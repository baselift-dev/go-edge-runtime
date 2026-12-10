// This trusted dependency runs immediately before the application module in
// the same static evaluation graph. The bootstrap removes the capability
// before application code can enumerate or call it.
const begin = globalThis.__go_edge_begin_runtime_init;
delete globalThis.__go_edge_begin_runtime_init;
if (typeof begin !== "function") {
  throw new Error("Missing runtime initialization boundary");
}
begin();
