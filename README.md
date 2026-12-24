# Pen-Test Console

A small web console for testing login security on your own local portal. It generates candidate credentials from a credential format, sends each one to a login endpoint, and saves every accepted login to `users.json`.

Use it only on portals you own or have permission to test.

## Files

| File | Purpose |
| --- | --- |
| `server.js` | Web server: access gate, console page, local test portal, engine control, downloads |
| `engine.js` | The brute-force engine (started as a child process by the console) |
| `public/index.html` | Console page (cyber design) |
| `public/login.html` | Access password page |
| `creds.example.json` | Example credential pattern file |
| `users.example.json` | Example user database |
| `creds.json`, `users.json` | Real data. Not in git. Created at start if missing. |

## Run locally

Needs Node.js 20 or newer. No npm dependencies.

```
npm start
```

Open http://localhost:3000. Enter the access password.

- Target URL defaults to `http://localhost:3000`. Local targets (`localhost`, `127.0.0.1`, `::1`) are always allowed. To use another host, list it in `ALLOWED_TARGET_HOSTS` on the server (comma-separated host names, no paths). Login attempts go to `<target>/login?login=<login>&password=<password>`.
- **Start Engine / Stop Engine** runs and stops the pen test.
- Download buttons export `users.json`, `pentest-summary.json` and `creds.json`.
- The page also has a **Log out** button.

## Access password

The console and all `/api/*` endpoints need an access password. The built-in default is stored as a SHA-256 hash in `server.js`.

To use your own password, set the `ACCESS_PASSWORD` environment variable. It replaces the built-in default.

Login sessions use a signed cookie. They stay valid after a restart and work on every machine. Changing `ACCESS_PASSWORD` logs everyone out. Optionally set `SESSION_SECRET` to sign cookies with a separate value.

## Deploy on Railway

1. Push this repo to GitHub.
2. In Railway: **New Project → Deploy from GitHub repo** and pick this repo.
3. Railway runs `npm start` and passes its own `PORT`. No extra config is needed.
4. Optional variables (Railway → Settings → Variables):
   - `ACCESS_PASSWORD` - your own access password (overrides the built-in one).
   - `ALLOWED_TARGET_HOSTS` - extra hosts the engine may test, comma-separated (example: `portal.example.com`). Use only hosts you own or have written permission to test.
   - `CREDS_JSON` - the JSON text for `creds.json`. Used when the file is missing.
   - `USERS_JSON` - the JSON text for `users.json`. Used when the file is missing.
5. Without `CREDS_JSON` / `USERS_JSON`, the app starts with the example files.

Railway's disk is temporary. Found logins and downloaded data reset on redeploy. Attach a Railway volume or use `USERS_JSON` if you need to keep data.

## Deploy on Fly.io

This repo includes `fly.toml` and a `Dockerfile`.

1. Install `flyctl` and log in: `fly auth login`.
2. From the repo folder run `fly deploy` (use `fly launch` the first time if the app does not exist yet).
3. Make sure `app = "pen-test-console"` in `fly.toml` is your Fly app name. Add `primary_region` if you need a region.
4. On Fly the app listens on `0.0.0.0:8080`, which matches `internal_port = 8080` in `fly.toml`.
5. Optional secrets: `fly secrets set ACCESS_PASSWORD=your-password` and `fly secrets set ALLOWED_TARGET_HOSTS=portal.example.com`.

The Fly machine disk is temporary. Found logins reset on each deploy.

## Data format

`creds.json`:

```json
{ "login": "D1023983", "password": "345752" }
```

The engine reads the format from these two values:

- Login: the part before the last 4 characters is the fixed prefix (for `D1023983` it is `D102`). The engine adds 4 random digits, e.g. `D1027341`.
- Password: the engine makes random guesses with the same length and type. Digits only gives 6 random digits, e.g. `845201`.

`users.json` is an array of user objects:

```json
{ "login": "D0000001", "password": "482913", "fullName": "ADEYEMI, Chinedu Example", "email": "chinedu.example@example.com", "phone": "+234-08000000001", "test": true }
```

When the engine finds a working login, it sets `cracked: true` and `crackedAt` on that user.

## Endpoints

- `POST /api/auth/login` - body `{ "password": "..." }`. Sets the session cookie.
- `POST /api/auth/logout` - clears the session.
- `GET /api/pentest/status` - live engine state (stats, logs, recent hits).
- `POST /api/pentest/start` - body `{ "targetUrl": "http://host:port" }`. Starts the engine.
- `POST /api/pentest/stop` - stops the engine.
- `GET /api/download/users.json` - downloads `users.json`.
- `GET /api/download/summary.json` - downloads `pentest-summary.json`.
- `GET /api/download/creds.json` - downloads `creds.json`.
