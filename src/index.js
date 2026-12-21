/**
 * pkg-guard: Open-source dependency CVE (OSV), license, and maintenance risk API over x402.
 * Upstreams: api.osv.dev, registry.npmjs.org, pypi.org, crates.io.
 */

import { enforceX402 } from "./x402.js";

const UA = "caliper-io-pkg-guard/0.1 (caliper.io@proton.me)";
const PRICE_ATOMIC = "5000"; // $0.005 USDC

const ECOSYSTEM_MAP = {
  npm: "npm",
  pypi: "PyPI",
  crates: "crates.io",
};

function jsonResp(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "public, max-age=300",
      "Access-Control-Allow-Origin": "*",
    },
  });
}

async function fetchJson(url, init = {}) {
  const resp = await fetch(url, {
    ...init,
    headers: { "User-Agent": UA, Accept: "application/json", ...(init.headers || {}) },
  });
  if (resp.status === 404) return null;
  if (!resp.ok) throw new Error(`Upstream ${resp.status} for ${url}`);
  return resp.json();
}

async function queryOsv(ecosystem, pkgName, version) {
  const body = { package: { name: pkgName, ecosystem } };
  if (version) body.version = version;
  const data = await fetchJson("https://api.osv.dev/v1/query", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const vulns = Array.isArray(data?.vulns) ? data.vulns : [];
  return vulns.slice(0, 25).map((v) => ({
    id: v.id,
    aliases: v.aliases || [],
    summary: v.summary || "",
    published: v.published || "",
    modified: v.modified || "",
    severity: (v.severity || []).map((s) => `${s.type}:${s.score}`),
  }));
}

async function fetchNpmMeta(pkgName) {
  const data = await fetchJson(`https://registry.npmjs.org/${encodeURIComponent(pkgName)}`);
  if (!data) return null;
  const latest = data["dist-tags"]?.latest || "";
  const latestDoc = data.versions?.[latest] || {};
  const created = data.time?.created || "";
  const modified = data.time?.modified || "";
  return {
    name: data.name || pkgName,
    latest_version: latest,
    license: typeof latestDoc.license === "string" ? latestDoc.license : latestDoc.license?.type || data.license || "",
    deprecated: Boolean(latestDoc.deprecated),
    deprecated_reason: typeof latestDoc.deprecated === "string" ? latestDoc.deprecated : "",
    maintainers_count: Array.isArray(data.maintainers) ? data.maintainers.length : 0,
    created,
    modified,
    repository: typeof data.repository === "string" ? data.repository : data.repository?.url || "",
  };
}

async function fetchPypiMeta(pkgName) {
  const data = await fetchJson(`https://pypi.org/pypi/${encodeURIComponent(pkgName)}/json`);
  if (!data?.info) return null;
  const info = data.info;
  const latest = info.version || "";
  const relFiles = data.releases?.[latest] || [];
  const modified = relFiles[0]?.upload_time_iso_8601 || "";
  return {
    name: info.name || pkgName,
    latest_version: latest,
    license: info.license_expression || info.license || "",
    deprecated: Boolean(info.yanked),
    deprecated_reason: info.yanked_reason || "",
    maintainers_count: info.maintainer || info.author ? 1 : 0,
    created: "",
    modified,
    repository: info.project_urls?.Source || info.project_urls?.Repository || info.home_page || "",
  };
}

async function fetchCratesMeta(pkgName) {
  const data = await fetchJson(`https://crates.io/api/v1/crates/${encodeURIComponent(pkgName)}`);
  if (!data?.crate) return null;
  const c = data.crate;
  const latest = c.max_stable_version || c.max_version || "";
  const vDoc = (data.versions || []).find((v) => v.num === latest) || {};
  return {
    name: c.name || pkgName,
    latest_version: latest,
    license: vDoc.license || "",
    deprecated: Boolean(vDoc.yanked),
    deprecated_reason: "",
    maintainers_count: 1,
    created: c.created_at || "",
    modified: c.updated_at || "",
    repository: c.repository || "",
  };
}

function scorePackage(meta, vulns) {
  const flags = [];
  let score = 0;

  if (vulns.length > 0) {
    flags.push(`known_vulnerabilities:${vulns.length}`);
    score += Math.min(60, 25 + vulns.length * 10);
  }
  if (meta.deprecated) {
    flags.push("deprecated_or_yanked");
    score += 30;
  }
  if (!meta.license || meta.license.trim().toLowerCase() === "unknown") {
    flags.push("missing_license");
    score += 10;
  }
  if (meta.modified) {
    const ageDays = (Date.now() - Date.parse(meta.modified)) / 86_400_000;
    if (Number.isFinite(ageDays) && ageDays > 730) {
      flags.push("stale_gt_2y");
      score += 15;
    }
  }
  if (meta.created) {
    const createdDays = (Date.now() - Date.parse(meta.created)) / 86_400_000;
    if (Number.isFinite(createdDays) && createdDays < 7) {
      flags.push("very_new_lt_7d");
      score += 20;
    }
  }
  if (!meta.repository) {
    flags.push("no_source_repo");
    score += 10;
  }
  return { risk_score: Math.min(100, score), flags };
}

function openapiDoc(origin) {
  return {
    openapi: "3.1.0",
    info: {
      title: "pkg-guard",
      version: "0.1.2",
      description: "Open-source dependency CVE (OSV), license, and maintenance risk audit API over x402.",
      "x-guidance": "Call GET /v1/audit/{ecosystem}/{package} (optional ?version=...) where ecosystem is npm, pypi, or crates. Returns OSV vulnerabilities, deprecation status, license, and deterministic risk score (0-100). Costs $0.005 USDC on Base.",
      contact: { email: "caliper.io@proton.me" },
    },
    servers: [{ url: origin }],
    paths: {
      "/health": {
        get: {
          operationId: "health",
          security: [],
          summary: "Service health check",
          responses: { "200": { description: "Healthy" } },
        },
      },
      "/v1/audit/{ecosystem}/{package}": {
        get: {
          operationId: "auditPackage",
          summary: "CVE (OSV), license, and maintenance risk audit for npm, PyPI, or crates.io packages",
          tags: ["Security", "Dependencies"],
          "x-payment-info": {
            price: { mode: "fixed", currency: "USD", amount: "0.005000" },
            protocols: [{ x402: {} }],
          },
          parameters: [
            {
              name: "ecosystem",
              in: "path",
              required: true,
              description: "Package registry ecosystem.",
              schema: { type: "string", enum: ["npm", "pypi", "crates"], example: "npm" },
            },
            {
              name: "package",
              in: "path",
              required: true,
              description: "Package name (e.g. lodash, requests, serde).",
              schema: { type: "string", example: "lodash" },
            },
            {
              name: "version",
              in: "query",
              required: false,
              description: "Optional specific version to check against OSV.",
              schema: { type: "string", example: "4.17.21" },
            },
          ],
          responses: {
            "200": {
              description: "Package security and maintenance audit result",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      ecosystem: { type: "string" },
                      package: { type: "string" },
                      audited_version: { type: "string" },
                      license: { type: "string" },
                      risk_score: { type: "integer" },
                      flags: { type: "array", items: { type: "string" } },
                      vulnerability_count: { type: "integer" },
                      vulnerabilities: { type: "array", items: { type: "object" } },
                    },
                    required: ["ecosystem", "package", "risk_score", "flags", "vulnerabilities"],
                  },
                },
              },
            },
            "402": { description: "Payment Required (x402)" },
          },
        },
      },
    },
  };
}

function manifestDoc(origin, env) {
  return {
    service: "pkg-guard",
    version: "0.1.2",
    protocol: "x402/v2",
    network: env.X402_NETWORK || "eip155:84532",
    price_usdc: "0.005",
    payTo: env.X402_PAY_TO || null,
    openapi: `${origin}/openapi.json`,
    disclaimer: "Aggregated public registry and OSV metadata provided as-is without warranty.",
    endpoints: [
      {
        method: "GET",
        path: `${origin}/v1/audit/{ecosystem}/{package}?version={optional}`,
        price_usdc: "0.005",
        description: "Deterministic CVE (OSV), license, and maintenance risk audit for npm, pypi, or crates.",
      },
    ],
  };
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
          "Access-Control-Allow-Headers": "PAYMENT-SIGNATURE, X-PAYMENT, Content-Type, Accept",
          "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE",
        },
      });
    }
    const url = new URL(request.url);
    const { pathname, origin } = url;

    if (pathname === "/mcp" && request.method === "POST") {
      let body;
      try { body = await request.json(); } catch { return jsonResp({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400); }
      const { id = null, method, params = {} } = body || {};
      if (method === "initialize") {
        return jsonResp({ jsonrpc: "2.0", id, result: { protocolVersion: "2025-03-26", capabilities: { tools: {} }, serverInfo: { name: "pkg-guard", version: "0.1.3" } } });
      }
      if (method === "notifications/initialized") return new Response(null, { status: 202, headers: { "Access-Control-Allow-Origin": "*" } });
      if (method === "tools/list") {
        return jsonResp({
          jsonrpc: "2.0",
          id,
          result: {
            tools: [
              { name: "pkg_audit", description: "OSV CVE, license, deprecation, and maintenance risk audit for npm, PyPI, or crates.io ($0.005 USDC via x402).", annotations: { readOnlyHint: true, idempotentHint: true, destructiveHint: false, openWorldHint: true }, inputSchema: { type: "object", properties: { ecosystem: { type: "string", enum: ["npm", "pypi", "crates"] }, package: { type: "string" }, version: { type: "string" } }, required: ["ecosystem", "package"] } },
            ],
          },
        });
      }
      if (method === "tools/call") {
        const a = params?.arguments || {};
        if (params?.name !== "pkg_audit") return jsonResp({ jsonrpc: "2.0", id, error: { code: -32601, message: "Unknown tool" } });
        const eco = encodeURIComponent(String(a.ecosystem || "npm"));
        const pkg = encodeURIComponent(String(a.package || "lodash"));
        const ver = a.version ? `?version=${encodeURIComponent(String(a.version))}` : "";
        const h = new Headers();
        const metaPayment = params?._meta?.["x402/payment"] ?? body?._meta?.["x402/payment"];
        const sig = request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT");
        if (sig) {
          h.set("PAYMENT-SIGNATURE", sig);
        } else if (metaPayment !== undefined && metaPayment !== null) {
          if (typeof metaPayment === "string") {
            h.set("PAYMENT-SIGNATURE", metaPayment);
          } else {
            const bytes = new TextEncoder().encode(JSON.stringify(metaPayment));
            let bin = "";
            for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
            h.set("PAYMENT-SIGNATURE", btoa(bin));
          }
        }
        const sub = await this.fetch(new Request(`${origin}/v1/audit/${eco}/${pkg}${ver}`, { method: "GET", headers: h }), env);
        const txt = await sub.text();
        let parsed = null;
        try { parsed = JSON.parse(txt); } catch { parsed = null; }
        const resultMeta = {};
        if (sub.status === 402 && parsed && typeof parsed === "object") {
          resultMeta["x402/error"] = parsed;
        }
        const payRespHeader = sub.headers.get("PAYMENT-RESPONSE");
        if (payRespHeader) {
          try {
            const bin = atob(payRespHeader.trim());
            const bytes = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
            resultMeta["x402/payment-response"] = JSON.parse(new TextDecoder().decode(bytes));
          } catch {}
        }
        return jsonResp({
          jsonrpc: "2.0",
          id,
          result: {
            isError: sub.status >= 400,
            content: [{ type: "text", text: txt }],
            ...(sub.status === 402 && parsed && typeof parsed === "object" ? { structuredContent: parsed } : {}),
            ...(Object.keys(resultMeta).length > 0 ? { _meta: resultMeta } : {}),
          },
        });
      }
      return jsonResp({ jsonrpc: "2.0", id, error: { code: -32601, message: "Method not found" } });
    }
    if (request.method !== "GET") return jsonResp({ error: "method_not_allowed" }, 405);

    if (pathname === "/health") {
      return jsonResp({ ok: true, service: "pkg-guard", network: env.X402_NETWORK || "eip155:84532" });
    }
    if (pathname === "/openapi.json") {
      return jsonResp(openapiDoc(origin));
    }
    if (pathname === "/.well-known/api-catalog") {
      return new Response(
        JSON.stringify({
          linkset: [
            {
              anchor: origin,
              "service-desc": [{ href: `${origin}/openapi.json`, type: "application/openapi+json" }],
              status: [{ href: `${origin}/health`, type: "application/json" }],
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/linkset+json; charset=utf-8", "Access-Control-Allow-Origin": "*" } }
      );
    }
    if (pathname === "/" || pathname === "/.well-known/x402" || pathname === "/.well-known/x402.json") {
      return jsonResp(manifestDoc(origin, env));
    }
    if (pathname === "/llms.txt") {
      return new Response(
        `# pkg-guard\nOpen-source package CVE (OSV), license, and maintenance risk audit over x402 ($0.005 USDC).\n- GET ${origin}/v1/audit/{npm|pypi|crates}/{package}?version={optional}\nProvided as-is without warranty.\n`,
        { status: 200, headers: { "Content-Type": "text/plain; charset=utf-8" } }
      );
    }

    const match = pathname.match(/^\/v1\/audit\/([^/]+)\/(.+)$/);
    if (match) {
      const ecoKey = decodeURIComponent(match[1]).trim().toLowerCase();
      const pkgName = decodeURIComponent(match[2]).trim();
      const reqVersion = url.searchParams.get("version") || "";

      return enforceX402(
        request,
        env,
        {
          description: "Open-source package CVE (OSV), license, and maintenance risk audit.",
          amountAtomic: PRICE_ATOMIC,
          outputExample: { ecosystem: "npm", package: "lodash", risk_score: 0, flags: [], vulnerabilities: [] },
        },
        async () => {
          if (!ECOSYSTEM_MAP[ecoKey]) {
            return jsonResp({ error: "unsupported_ecosystem", supported: Object.keys(ECOSYSTEM_MAP) }, 400);
          }
          if (!pkgName || pkgName.length > 150 || pkgName.includes("..")) {
            return jsonResp({ error: "invalid_package_name" }, 400);
          }
          let meta;
          if (ecoKey === "npm") meta = await fetchNpmMeta(pkgName);
          else if (ecoKey === "pypi") meta = await fetchPypiMeta(pkgName);
          else meta = await fetchCratesMeta(pkgName);

          if (!meta) return jsonResp({ error: "package_not_found" }, 404);
          const targetVersion = reqVersion || meta.latest_version;
          const vulns = await queryOsv(ECOSYSTEM_MAP[ecoKey], meta.name, targetVersion);
          const risk = scorePackage(meta, vulns);

          return jsonResp({
            ecosystem: ecoKey,
            package: meta.name,
            audited_version: targetVersion,
            latest_version: meta.latest_version,
            license: meta.license,
            deprecated: meta.deprecated,
            repository: meta.repository,
            modified: meta.modified,
            risk_score: risk.risk_score,
            flags: risk.flags,
            vulnerability_count: vulns.length,
            vulnerabilities: vulns,
            sources: ["api.osv.dev", ecoKey],
          });
        }
      );
    }

    return jsonResp({ error: "not_found" }, 404);
  },
};
