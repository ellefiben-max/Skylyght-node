# Skylight Cloud Website

Remote web surface for SKYLIGHT 100.

## Run locally

```powershell
npm start
```

Open `http://127.0.0.1:8787`.

The cloned device UI is served from `public/app.html`. It is copied from the firmware web UI so users see the same interface remotely.

## Security model

- Browser write actions require `X-Admin-PIN`.
- Set `SKYLIGHT_WEB_PIN` in production. If it is not set, the server creates a development PIN in `data/web-admin-pin.txt`.
- Board-origin requests require `X-Skylight-Board-ID` and `X-Skylight-Board-Secret`.
- The server stores only a SHA-256 hash of the board secret.
- UI actions are converted to typed queued commands such as `relay.setMode`, `schedule.lights`, and `system.reboot`.
- The browser cannot submit arbitrary shell commands or raw file paths.
- The server sends security headers including CSP, frame blocking, `nosniff`, same-origin referrer policy, and a restrictive permissions policy.

## Device/cloud endpoints

- `POST /api/boards/bootstrap`
- `POST /api/boards/heartbeat`
- `POST /api/boards/logs`
- `POST /api/boards/error`
- `GET /api/boards/commands`
- `POST /api/boards/commands/ack`

The current firmware already posts bootstrap, heartbeat, logs, and errors. To make remote actions reach the physical board, the firmware still needs a small polling loop that calls `/api/boards/commands`, applies known command types, then acknowledges them.

## User UI endpoints

The cloned UI calls the same routes as the device-local UI:

- `GET /api/status`
- `GET /api/settings`
- `POST /api/settings`
- `POST /api/relay`
- `GET /api/schedule/lights`
- `POST /api/schedule/lights`
- `GET /api/schedule/fans`
- `POST /api/schedule/fans`
- `GET /api/log`
- `POST /api/log/clear`
- `POST /api/time`
- `POST /api/reboot`
- `POST /api/reset`
- `POST /api/rtc/ack`

## Deployment notes

Use HTTPS in production. A small VPS, Fly.io, Render, or Railway is a better fit than static hosting because the server keeps board state and command queues in SQLite.

Set these environment variables:

```text
PORT=8787
HOST=0.0.0.0
SKYLIGHT_WEB_PIN=<strong admin pin>
SKYLIGHT_DB_PATH=/app/data/skylight.sqlite
```

Back up the SQLite database in `data/` or mount it as a persistent volume.

## Docker

```powershell
docker build -t skylight-cloud .
docker run --rm -p 8787:8787 -e SKYLIGHT_WEB_PIN=<strong admin pin> -v ${PWD}/data:/app/data skylight-cloud
```
