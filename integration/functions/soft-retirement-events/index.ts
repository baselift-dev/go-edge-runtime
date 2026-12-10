for await (const event of new EventManager()) {
  if (event.event_type === 'Log') console.log(event.event.msg.trimEnd());
  console.log('LIFECYCLE_EVENT ' + JSON.stringify({
    type: event.event_type,
    reason: event.event?.reason,
    service: event.metadata.service_path,
  }));
}
