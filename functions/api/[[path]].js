import {handle} from '../../cloudflare/api.mjs';

export function onRequest({request, env}) {
  const host = new URL(request.url).hostname;
  // Make a production database inaccessible from alternate Pages preview domains.
  if (typeof env.NOTEPAD_HOST !== 'string' || !env.NOTEPAD_HOST || host !== env.NOTEPAD_HOST) {
    return new Response(JSON.stringify({error:"Site not available on this hostname."}), {
      status:404, headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store"},
    });
  }
  return handle(request, env);
}
