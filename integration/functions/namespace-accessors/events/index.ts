import { inspect } from '../inspect.ts';
const boot = inspect();
for await (const event of new EventManager()) {
  if (event.event_type === 'Boot') console.log('NAMESPACE_ACCESSOR_EVENT '+JSON.stringify({boot, request:inspect()}));
}
