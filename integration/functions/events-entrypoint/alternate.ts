for await (const event of new EventManager()) {
  console.log("ALTERNATE_EVENT_ENTRYPOINT " + event.event_type);
}
export {};
