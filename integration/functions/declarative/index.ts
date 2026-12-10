export default { fetch(req: Request) { return new Response(`declarative:${req.method}`); } };
