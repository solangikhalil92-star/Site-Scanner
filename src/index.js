
export default {
  async fetch(request, env) {
    const cors = {
      "Access-Control-Allow-Origin": "https://solangikhalil92-star.github.io",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Authorization, Content-Type",
      "Vary": "Origin"
    };

    const respond = (data, status = 200) =>
      Response.json(data, { status, headers: cors });

    if (request.method === "OPTIONS") {
      return new Response(null, { headers: cors });
    }

    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/api/health" && request.method === "GET") {
      return respond({
        status: "online",
        service: "Blogger Security Manager",
        timestamp: new Date().toISOString()
      });
    }

    if (!["GET", "POST"].includes(request.method)) {
      return respond({ error: "Method not allowed" }, 405);
    }

    // Scanner endpoints use INGEST_TOKEN.
    // Dashboard endpoints use DASHBOARD_TOKEN.
    const token = ["/api/ingest", "/api/sites"].includes(path)
      ? env.INGEST_TOKEN
      : env.DASHBOARD_TOKEN;

    if (
      !token ||
      request.headers.get("Authorization") !== `Bearer ${token}`
    ) {
      return respond({ error: "Unauthorized" }, 401);
    }

    // Get all enabled websites for the private scanner.
    if (path === "/api/sites" && request.method === "GET") {
      try {
        const result = await env.DB.prepare(
          `SELECT id, name, url
           FROM sites
           WHERE enabled = 1
           ORDER BY id`
        ).all();

        return respond({
          status: "success",
          total: result.results.length,
          sites: result.results
        });
      } catch {
        return respond({ error: "Could not load websites" }, 500);
      }
    }

    if (path === "/api/db-test" && request.method === "GET") {
      try {
        const result = await env.DB.prepare(
          "SELECT id, name, url, enabled FROM sites"
        ).all();

        return respond({
          status: "success",
          database: "connected",
          sites: result.results
        });
      } catch {
        return respond({ error: "Database query failed" }, 500);
      }
    }

    if (path === "/api/summary" && request.method === "GET") {
      try {
        const sites = await env.DB.prepare(
          "SELECT id, name, url, enabled FROM sites ORDER BY id"
        ).all();

        const scans = await env.DB.prepare(
          `SELECT id, site_id, scanned_at, status, alert_count,
          high_count, medium_count, low_count, info_count
          FROM scans ORDER BY scanned_at DESC LIMIT 20`
        ).all();

        return respond({
          status: "success",
          database: "connected",
          sites: sites.results,
          recent_scans: scans.results
        });
      } catch {
        return respond({ error: "Database query failed" }, 500);
      }
    }

    if (path === "/api/ingest" && request.method === "POST") {
      try {
        const raw = await request.text();

        if (new TextEncoder().encode(raw).length > 100000) {
          return respond({ error: "Request too large" }, 413);
        }

        const data = JSON.parse(raw);

        if (
          !data ||
          typeof data.site_url !== "string" ||
          !Array.isArray(data.findings) ||
          data.findings.length > 100
        ) {
          return respond({ error: "Invalid scan data" }, 400);
        }

        const site = await env.DB.prepare(
          "SELECT id FROM sites WHERE url = ? AND enabled = 1"
        ).bind(data.site_url).first();

        if (!site) {
          return respond({ error: "Website is not registered" }, 404);
        }

        const allowedRisks = ["high", "medium", "low", "info"];

        const findings = data.findings.map(f => ({
          title: String(f.title || "Security finding").slice(0, 200),
          risk: allowedRisks.includes(String(f.risk).toLowerCase())
            ? String(f.risk).toLowerCase() : "info",
          description: String(f.description || "").slice(0, 2000),
          url: String(f.url || data.site_url).slice(0, 2048)
        }));

        const count = risk =>
          findings.filter(f => f.risk === risk).length;

        const result = await env.DB.prepare(
          `INSERT INTO scans
          (site_id, status, alert_count, high_count,
          medium_count, low_count, info_count)
          VALUES (?, 'completed', ?, ?, ?, ?, ?)`
        ).bind(
          site.id,
          findings.length,
          count("high"),
          count("medium"),
          count("low"),
          count("info")
        ).run();

        const scanId = result.meta.last_row_id;

        if (findings.length) {
          const statements = findings.map(f =>
            env.DB.prepare(
              `INSERT INTO findings
              (scan_id, title, risk, description, url)
              VALUES (?, ?, ?, ?, ?)`
            ).bind(
              scanId,
              f.title,
              f.risk,
              f.description,
              f.url
            )
          );

          await env.DB.batch(statements);
        }

        return respond({
          status: "success",
          message: "Scan results saved",
          scan_id: scanId,
          findings_saved: findings.length
        });
      } catch {
        return respond({ error: "Could not save scan results" }, 400);
      }
    }

    return respond({ error: "Not found" }, 404);
  }
};
