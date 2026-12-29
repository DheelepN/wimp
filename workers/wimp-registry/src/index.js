// SPDX-License-Identifier: MIT OR Apache-2.0
// Read-only Cloudflare Worker backing the WIMP Package Registry API.
// Trust anchor: immutable GitHub Pages index.json (zero install scripts, zero write endpoints).

const DEFAULT_INDEX_URL = "https://dheelepn.github.io/wimp/registry/index.json";

const CORS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, OPTIONS",
  "access-control-allow-headers": "content-type",
};

function json(body, status = 200) {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "public, max-age=300", ...CORS },
  });
}

async function fetchIndex(env) {
  const url = env.REGISTRY_INDEX_URL || DEFAULT_INDEX_URL;
  const resp = await fetch(url, { cf: { cacheTtl: 300, cacheEverything: true } });
  if (!resp.ok) throw new Error(`upstream index HTTP ${resp.status}`);
  return resp.json();
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    if (request.method !== "GET") return json({ error: "read-only registry; GET only" }, 405);

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    try {
      const idx = await fetchIndex(env);
      const pkgs = Array.isArray(idx.packages) ? idx.packages : [];

      if (path === "/") {
        return json({
          name: "WIMP Package Registry Worker",
          registry: idx.registry,
          install_scripts: "forbidden",
          package_count: pkgs.length,
          endpoints: ["/packages", "/packages?q=<term>", "/packages/<name>", "/verify/<name>/<sha256>"],
        });
      }

      if (path === "/packages") {
        const q = (url.searchParams.get("q") || "").trim().toLowerCase();
        const filtered = q ? pkgs.filter((p) => p.name.toLowerCase().includes(q)) : pkgs;
        return json({ registry: idx.registry, count: filtered.length, packages: filtered });
      }

      const pkgMatch = path.match(/^\/packages\/([a-z0-9_-]{1,64})$/);
      if (pkgMatch) {
        const found = pkgs.find((p) => p.name === pkgMatch[1]);
        if (!found) return json({ error: "package not found" }, 404);
        return json({
          ...found,
          download_url: `${idx.base_url}${found.file}`,
          install_scripts: "forbidden",
        });
      }

      const verMatch = path.match(/^\/verify\/([a-z0-9_-]{1,64})\/([a-fA-F0-9]{64})$/);
      if (verMatch) {
        const found = pkgs.find((p) => p.name === verMatch[1]);
        if (!found) return json({ error: "package not found" }, 404);
        const match = found.sha256.toLowerCase() === verMatch[2].toLowerCase();
        return json({ name: found.name, version: found.version, ok: match, expected_sha256: found.sha256 }, match ? 200 : 409);
      }

      return json({ error: "not found" }, 404);
    } catch (err) {
      return json({ error: "registry unavailable", detail: String(err.message || err) }, 502);
    }
  },
};
