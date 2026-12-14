# LockWatcher contact Worker

Deploys the Turnstile-gated contact form for:

https://jahidjahid18.github.io/apps-policy/lockwatcher/contact.html

## Secrets

Set these in Cloudflare; do not commit them.

- `TURNSTILE_SECRET`
- `CONTACT_EMAIL`

`ALLOWED_ORIGIN` is in `wrangler.toml`.

## Deploy

```bash
pnpm dlx wrangler@latest deploy
```

The Worker returns a `mailto:` URL after verifying Turnstile. It stores nothing.
