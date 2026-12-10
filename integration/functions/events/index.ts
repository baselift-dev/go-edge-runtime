for await (const event of new EventManager()) {
  console.log(JSON.stringify({ type: event.event_type, data: event.event, service: event.metadata.service_path }));
}
