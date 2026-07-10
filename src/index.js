/**
 * ClipCadence waitlist Worker.
 *
 * Static assets are served ahead of this Worker (no run_worker_first), so
 * only non-asset routes land here:
 *   POST /api/waitlist         — join the waitlist (form-encoded or JSON)
 *   GET  /api/waitlist/export  — CSV export, requires EXPORT_TOKEN bearer auth
 */

// Pragmatic email check: one @, no whitespace, a dot in the domain.
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const MAX_EMAIL_LENGTH = 254;

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === "/api/waitlist") {
      if (request.method !== "POST") {
        return new Response("Method Not Allowed", {
          status: 405,
          headers: { Allow: "POST" },
        });
      }
      return handleSignup(request, env);
    }

    if (url.pathname === "/api/waitlist/export") {
      if (request.method !== "GET") {
        return new Response("Method Not Allowed", {
          status: 405,
          headers: { Allow: "GET" },
        });
      }
      return handleExport(request, env);
    }

    return new Response("Not Found", { status: 404 });
  },
};

async function handleSignup(request, env) {
  const contentType = request.headers.get("Content-Type") || "";
  const isJson = contentType.includes("application/json");

  let email = "";
  let honeypot = "";
  try {
    if (isJson) {
      const body = await request.json();
      email = typeof body.email === "string" ? body.email : "";
      honeypot = typeof body.company === "string" ? body.company : "";
    } else {
      const form = await request.formData();
      email = String(form.get("email") ?? "");
      honeypot = String(form.get("company") ?? "");
    }
  } catch {
    return signupFailure(request, isJson);
  }

  // Honeypot tripped: pretend it worked, store nothing.
  if (honeypot.trim() !== "") {
    return signupSuccess(request, isJson);
  }

  email = email.trim().toLowerCase();
  if (email.length > MAX_EMAIL_LENGTH || !EMAIL_RE.test(email)) {
    return signupFailure(request, isJson);
  }

  const record = {
    ts: new Date().toISOString(),
    ua: request.headers.get("User-Agent") || "",
    referer: request.headers.get("Referer") || "",
    country: request.cf?.country ?? "",
  };
  // Keyed by email: re-submitting overwrites, so duplicates stay silent.
  // ts/country mirrored into metadata so the export can list() without
  // a get() per key.
  await env.WAITLIST.put(email, JSON.stringify(record), {
    metadata: { ts: record.ts, country: record.country },
  });

  return signupSuccess(request, isJson);
}

function signupSuccess(request, isJson) {
  if (isJson) {
    return Response.json({ ok: true });
  }
  return seeOther(request, "/?joined=1");
}

function signupFailure(request, isJson) {
  if (isJson) {
    return Response.json({ ok: false, error: "invalid_email" }, { status: 400 });
  }
  return seeOther(request, "/?error=email");
}

function seeOther(request, path) {
  return new Response(null, {
    status: 303,
    headers: { Location: new URL(path, request.url).toString() },
  });
}

async function handleExport(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice("Bearer ".length) : "";
  if (!env.EXPORT_TOKEN || !timingSafeEqual(token, env.EXPORT_TOKEN)) {
    return new Response("Unauthorized", { status: 401 });
  }

  const rows = ["email,ts,country"];
  let cursor;
  do {
    const page = await env.WAITLIST.list({ cursor });
    for (const key of page.keys) {
      let { ts = "", country = "" } = key.metadata ?? {};
      if (!key.metadata) {
        // Entry written without metadata (e.g. by hand) — fall back to the value.
        const record = await env.WAITLIST.get(key.name, "json");
        ts = record?.ts ?? "";
        country = record?.country ?? "";
      }
      rows.push([key.name, ts, country].map(csvField).join(","));
    }
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);

  return new Response(rows.join("\n") + "\n", {
    headers: {
      "Content-Type": "text/csv; charset=utf-8",
      "Content-Disposition": 'attachment; filename="waitlist.csv"',
    },
  });
}

function csvField(value) {
  return /[",\n]/.test(value) ? '"' + value.replaceAll('"', '""') + '"' : value;
}

// Constant-time comparison so the export token can't be guessed
// byte-by-byte via response timing.
function timingSafeEqual(a, b) {
  const enc = new TextEncoder();
  const aBuf = enc.encode(a);
  const bBuf = enc.encode(b);
  if (aBuf.byteLength !== bBuf.byteLength) return false;
  return crypto.subtle.timingSafeEqual(aBuf, bBuf);
}
