
export default {
  async fetch(request, env) {
    const corsHeaders = {
      "Access-Control-Allow-Origin": "https://solangikhalil92-star.github.io",
      "Access-Control-Allow-Methods": "GET, OPTIONS",
      "Access-Control-Allow-Headers": "Authorization, Content-Type"
    };

    if (request.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders });
    }

    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      return Response.json({
        status: "online",
        service: "Blogger Security Manager"
      }, { headers: corsHeaders });
    }

    if (url.pathname === "/api/db-test") {
      try {
        const result = await env.DB.prepare(
          "SELECT id, name, url, enabled FROM sites"
        ).all();

        return Response.json({
          status: "success",
          database: "connected",
          sites: result.results
        }, { headers: corsHeaders });
      } catch (error) {
        return Response.json({
          status: "error",
          message: "Database query failed"
        }, { status: 500, headers: corsHeaders });
      }
    }

    return Response.json({
      message: "Blogger Security API is running."
    }, { headers: corsHeaders });
  }
};
