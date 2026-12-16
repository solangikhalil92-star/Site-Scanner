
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
      return new Response(null, { status: 204, headers: cors });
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

    // Separate scanner and dashboard authentication.
    // Scanner can only GET enabled websites.
    // Dashboard can POST new websites.
    let token;

    if (path === "/api/ingest") {
      token = env.INGEST_TOKEN;
    } else if (path === "/api/sites" && request.method === "GET") {
      token = env.INGEST_TOKEN;
    } else {
      token = env.DASHBOARD_TOKEN;
    }

    if (
      !token ||
      request.headers.get("Authorization") !== `Bearer ${token}`
    ) {
      return respond({ error: "Unauthorized" }, 401);
    }

    // GET: Enabled websites for automated scanner.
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

    // POST: Add a new website from the private dashboard.
    if (path === "/api/sites" && request.method === "POST") {
      try {
        const raw = await request.text();

        if (new TextEncoder().encode(raw).length > 10000) {
          return respond({ error: "Request too large" }, 413);
        }

        let data;

        try {
          data = JSON.parse(raw);
        } catch {
          return respond({ error: "Invalid JSON data" }, 400);
        }

        if (
          !data ||
          typeof data.name !== "string" ||
          typeof data.url !== "string"
        ) {
          return respond({
            error: "Website name and URL are required"
          }, 400);
        }

        const name = data.name.trim();
        const rawURL = data.url.trim();

        if (!name || name.length > 100) {
          return respond({
            error: "Website name must be 1-100 characters"
          }, 400);
        }

        if (!rawURL || rawURL.length > 2048) {
          return respond({ error: "Invalid website URL" }, 400);
        }

        let websiteURL;

        try {
          websiteURL = new URL(rawURL);
        } catch {
          return respond({ error: "Invalid website URL" }, 400);
        }

        if (
          websiteURL.protocol !== "https:" ||
          !websiteURL.hostname ||
          websiteURL.username ||
          websiteURL.password ||
          websiteURL.pathname !== "/" ||
          websiteURL.search ||
          websiteURL.hash
        ) {
          return respond({
            error: "Enter a valid HTTPS website root URL"
          }, 400);
        }

        const cleanURL = websiteURL.origin + "/";

        const existing = await env.DB.prepare(
          "SELECT id FROM sites WHERE url = ?"
        ).bind(cleanURL).first();

        if (existing) {
          return respond({
            error: "This website is already registered",
            website_id: existing.id
          }, 409);
        }

        const result = await env.DB.prepare(
          `INSERT INTO sites (name, url, enabled)
           VALUES (?, ?, 1)`
        ).bind(name, cleanURL).run();

        return respond({
          status: "success",
          message: "Website added successfully",
          website: {
            id: result.meta.last_row_id,
            name,
            url: cleanURL,
            enabled: 1
          }
        }, 201);

      } catch {
        return respond({
          error: "Could not add website. Check database configuration."
        }, 500);
      }
    }

    // Database test.
    if (path === "/api/db-test" && request.method === "GET") {
      try {
        const result = await env.DB.prepare(
          `SELECT id, name, url, enabled
           FROM sites
           ORDER BY id`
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

    // Detailed dashboard summary.
    if (path === "/api/summary" && request.method === "GET") {
      try {
        const sites = await env.DB.prepare(
          `SELECT id, name, url, enabled
           FROM sites
           ORDER BY id`
        ).all();

        const scans = await env.DB.prepare(
          `SELECT
             scans.id,
             scans.site_id,
             sites.name AS site_name,
             sites.url AS site_url,
             scans.scanned_at,
             scans.status,
             scans.alert_count,
             scans.high_count,
             scans.medium_count,
             scans.low_count,
             scans.info_count
           FROM scans
           LEFT JOIN sites ON sites.id = scans.site_id
           ORDER BY scans.scanned_at DESC
           LIMIT 50`
        ).all();

        const findings = await env.DB.prepare(
          `SELECT
             findings.id,
             findings.scan_id,
             scans.site_id,
             sites.name AS site_name,
             sites.url AS site_url,
             scans.scanned_at,
             findings.title,
             findings.risk,
             findings.description,
             findings.url
           FROM findings
           JOIN scans ON scans.id = findings.scan_id
           JOIN sites ON sites.id = scans.site_id
           ORDER BY scans.scanned_at DESC, findings.id DESC
           LIMIT 200`
        ).all();

        const totals = await env.DB.prepare(
          `SELECT
             COUNT(*) AS total_scans,
             COALESCE(SUM(high_count), 0) AS high_count,
             COALESCE(SUM(medium_count), 0) AS medium_count,
             COALESCE(SUM(low_count), 0) AS low_count,
             COALESCE(SUM(info_count), 0) AS info_count
           FROM scans`
        ).first();

        return respond({
          status: "success",
          database: "connected",
          sites: sites.results,
          recent_scans: scans.results,
          recent_findings: findings.results,
          totals: totals
        });

      } catch {
        return respond({
          error: "Database query failed"
        }, 500);
      }
    }

    // Save scanner results.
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
          `SELECT id FROM sites
           WHERE url = ? AND enabled = 1`
        ).bind(data.site_url).first();

        if (!site) {
          return respond({
            error: "Website is not registered or is disabled"
          }, 404);
        }

        const allowedRisks = ["high", "medium", "low", "info"];

        const findings = data.findings.map(f => ({
          title: String(f.title || "Security finding").slice(0, 200),
          risk: allowedRisks.includes(
            String(f.risk).toLowerCase()
          ) ? String(f.risk).toLowerCase() : "info",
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
        return respond({
          error: "Could not save scan results"
        }, 400);
      }
    }

    return respond({ error: "Not found" }, 404);
  }
};
