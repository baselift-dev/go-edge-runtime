for await (const event of new EventManager()) {
  console.log("INSPECTOR_EVENT", JSON.stringify(event));
}
