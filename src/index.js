
export default {
  async fetch(request, env) {
    const origin = "https://solangikhalil92-star.github.io";

    const corsHeaders = {
      "Access-Control-Allow-Origin": origin,
      "Access-Control-Allow-Methods": "GET, OPTIONS",
      "Access-Control-Allow-Headers": "Authorization, Content-Type",
      "Vary": "Origin"
    };

    const respond = (data, status = 200) =>
      Response.json(data, {
        status,
        headers: corsHeaders
      });

    if (request.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders });
    }

    if (request.method !== "GET") {
      return respond({ error: "Method not allowed" }, 405);
    }

    const url = new URL(request.url);

    // Public health check
    if (url.pathname === "/api/health") {
      return respond({
        status: "online",
        service: "Blogger Security Manager"
      });
    }

    // Protect all other API routes
    const auth = request.headers.get("Authorization");
    if (!env.DASHBOARD_TOKEN ||
        auth !== `Bearer ${env.DASHBOARD_TOKEN}`) {
      return respond({ error: "Unauthorized" }, 401);
    }

    if (url.pathname === "/api/db-test" ||
        url.pathname === "/api/summary") {
      try {
        const sites = await env.DB.prepare(
          "SELECT id, name, url, enabled FROM sites ORDER BY id"
        ).all();

        const scans = await env.DB.prepare(
          `SELECT id, site_id, scanned_at, status,
          alert_count, high_count, medium_count, low_count, info_count
          FROM scans ORDER BY scanned_at DESC LIMIT 20`
        ).all();

        return respond({
          status: "success",
          database: "connected",
          sites: sites.results,
          recent_scans: scans.results
        });
      } catch (error) {
        return respond({
          status: "error",
          message: "Database query failed"
        }, 500);
      }
    }

    return respond({ error: "Not found" }, 404);
  }
};
