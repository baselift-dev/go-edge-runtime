import value from 'local-pkg'; import lib from '@local/lib/value'; Deno.serve(()=>Response.json({value,lib}));
