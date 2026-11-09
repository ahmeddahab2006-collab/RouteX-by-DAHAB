# RouteX by DAHAB

منصة حجز ومتابعة ميكروباصات (راكب · سائق · أدمن).
A microbus booking and queue-management platform (passenger · driver · admin).

Built by **Ahmed Dahab** — DAHAB.

## Structure

```
index.html          Front end (single-file web app, deployed by Cloudflare Pages)
_headers            Security headers for Cloudflare Pages
db/routex_schema.sql  Supabase schema, RLS policies and RPC functions (run once in SQL Editor)
```

## Setup

1. Create a Supabase project and run `db/routex_schema.sql` in the SQL Editor.
2. Open `index.html` and set `SUPABASE_URL` and `SUPABASE_ANON_KEY` in the `CONFIG` object.
   Only the **anon public** key goes here. Never put the `service_role` key in the front end.
3. Deploy: Cloudflare Pages connected to this repository (no build command, output directory `/`).

## Notes

- Authentication uses email one-time codes through Supabase Auth.
- Admin rights are granted only by inserting a user id into the `admins` table, never from the front end.
