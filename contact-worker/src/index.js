function cors(origin) {
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Vary": "Origin",
  };
}

function json(data, status, origin) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...cors(origin),
    },
  });
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    const allowed = env.ALLOWED_ORIGIN || "https://jahidjahid18.github.io";

    if (origin !== allowed) {
      return new Response("Forbidden", { status: 403 });
    }

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: cors(origin) });
    }

    if (request.method !== "POST") {
      return json({ error: "Method not allowed" }, 405, origin);
    }

    if (!env.TURNSTILE_SECRET || !env.CONTACT_EMAIL) {
      return json({ error: "Server is not configured" }, 500, origin);
    }

    let form;
    try {
      form = await request.formData();
    } catch {
      return json({ error: "Invalid form data" }, 400, origin);
    }

    // Simple honeypot; people never see this field.
    if ((form.get("website") || "").toString().trim() !== "") {
      return json({ error: "Spam detected" }, 400, origin);
    }

    const token = (form.get("cf-turnstile-response") || "").toString();
    if (!token) {
      return json({ error: "Please complete the verification" }, 400, origin);
    }

    const verifyBody = new URLSearchParams();
    verifyBody.set("secret", env.TURNSTILE_SECRET);
    verifyBody.set("response", token);
    const ip = request.headers.get("CF-Connecting-IP");
    if (ip) verifyBody.set("remoteip", ip);

    const verifyResponse = await fetch(
      "https://challenges.cloudflare.com/turnstile/v0/siteverify",
      { method: "POST", body: verifyBody },
    );
    const verification = await verifyResponse.json();

    if (!verification.success) {
      return json({ error: "Verification failed. Please try again." }, 403, origin);
    }

    const subject = (form.get("subject") || "").toString().trim().slice(0, 120);
    const message = (form.get("message") || "").toString().trim().slice(0, 4000);
    const replyEmail = (form.get("email") || "").toString().trim().slice(0, 200);

    if (!message) {
      return json({ error: "Please enter a message" }, 400, origin);
    }
    if (subject.length < 2) {
      return json({ error: "Please enter a subject" }, 400, origin);
    }

    const finalSubject = `[LockWatcher Contact] ${subject}`;
    const body = [
      message,
      "",
      "---",
      `Reply email: ${replyEmail || "not provided"}`,
      `Submitted from: ${origin}`,
    ].join("\n");

    const mailto =
      `mailto:${env.CONTACT_EMAIL}` +
      `?subject=${encodeURIComponent(finalSubject)}` +
      `&body=${encodeURIComponent(body)}`;

    return json({ ok: true, mailto }, 200, origin);
  },
};
