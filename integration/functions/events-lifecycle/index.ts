const delay = Number(Deno.env.get("EVENT_DELAY_MS") ?? 0);
for await (const event of new EventManager()) {
  if (delay) await new Promise((resolve) => setTimeout(resolve, delay));
  console.log(
    "LIFECYCLE_EVENT " +
      JSON.stringify({
        type: event.event_type,
        reason: event.event?.reason,
        service: event.metadata.service_path,
      }),
  );
}
console.log("LIFECYCLE_EVENTS_DONE");
