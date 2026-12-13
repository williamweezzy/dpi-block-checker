export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method !== 'GET') return new Response('Method not allowed',{status:405});
    if (url.pathname === '/api/check') return Response.json({code:503},{status:503});
    const asset = Object.hasOwn(assets,url.pathname) ? assets[url.pathname] : null;
    return asset
      ? new Response(asset.body,{headers:{'Content-Type':asset.type,'X-Content-Type-Options':'nosniff'}})
      : new Response('Not found',{status:404});
  },
};
