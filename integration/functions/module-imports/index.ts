import data from './data.json' with { type: 'json' };
import { result } from './sub.ts';
export default { async fetch() { const dynamic = await import('./dynamic.ts'); return Response.json({ data, result, dynamic: dynamic.value }); } };
