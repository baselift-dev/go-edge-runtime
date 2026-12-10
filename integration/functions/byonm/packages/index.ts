import value from 'local-pkg'; import extra from 'local-pkg/extra'; import asset from 'cjs-pkg'; Deno.serve(()=>Response.json({value,extra,asset}));
