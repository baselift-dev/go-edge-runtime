for await (const event of new EventManager()) {
  if (event.event_type === "Log") console.log("LOG_EVENT " + JSON.stringify(event.event));
}
