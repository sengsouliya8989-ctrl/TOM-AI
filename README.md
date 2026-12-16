# TOM AI — cloud starter

Lao-first private task workspace. Flask + PostgreSQL, PWA-installable web app.

## Deploy
This repository includes `render.yaml`. Create a Render Blueprint from this repository in Singapore. The Blueprint references the existing Render database named `tom-ai-db`; review the plan carefully and adopt the existing database rather than creating a duplicate.

## First launch
1. Open the deployed HTTPS URL.
2. Create the first owner account. Use a unique username and a password of at least 12 characters.
3. Thereafter, public registration is disabled; only that owner account can sign in.
4. Install on Android using browser menu → Add to Home screen. On Mac, use browser install/add-to-dock if available.

## Included
- Owner-only first-account setup, password hashing, signed secure sessions, CSRF checks.
- Task CRUD, status/priority, Lao command helper, CSV export.
- PostgreSQL in production; SQLite for local development.
- Health endpoint at `/healthz`.

## Important limitations
- The command helper is deterministic and local. It is **not** a connected large language model, speech assistant, or autonomous agent.
- No Gmail, Drive, contacts, calendar, photos, location, or personal-data integration.
- No paid API is configured.
- Render's Free Postgres has a limited lifetime and may expire; verify the current expiration in Render. A durable production system needs a paid database or an explicitly approved alternative.
- Back up exports regularly. Do not place secrets in this repository.
