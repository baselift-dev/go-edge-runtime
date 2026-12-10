Deno.serve(() => {
  console.log("USER_LOG_LEVEL_INFO");
  console.warn("USER_LOG_LEVEL_WARN");
  console.error("USER_LOG_LEVEL_ERROR");
  console.debug("USER_LOG_LEVEL_DEBUG");
  return new Response("logged-user");
});
