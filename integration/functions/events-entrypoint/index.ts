if (false) await import("./alternate.ts");
for await (const event of new EventManager()) {
  console.log("DEFAULT_EVENT_ENTRYPOINT " + event.event_type);
}
export {};
