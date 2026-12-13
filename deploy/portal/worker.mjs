// Cloudflare Worker route on the existing proxied hostname. Do not use a custom domain.
export default {
  async fetch(request) {
    const u = new URL(request.url);
    if (
      u.hostname !== "rpc-test.arxonchain.org" ||
      u.pathname !== "/" ||
      request.headers.has("Upgrade") ||
      !["GET", "HEAD"].includes(request.method) ||
      !request.headers.get("Accept")?.includes("text/html")
    )
      return fetch(request);
    const response = await fetch("https://app.arxonchain.org/rpc.html", {
      redirect: "manual",
    });
    if (response.status !== 200) return fetch(request);
    return new Response(request.method === "HEAD" ? null : response.body, {
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "Content-Security-Policy":
          "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline' https://app.arxonchain.org; font-src https://app.arxonchain.org; img-src https://app.arxonchain.org; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
      },
    });
  },
};
