import value from 'local-pkg'; import root from 'value'; import scope from './sub/mod.ts'; Deno.serve(()=>Response.json({value,root,scope}));
