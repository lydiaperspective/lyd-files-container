# Lyd Files Container

A self-hosted, browser-based file manager designed to run with Podman Compose. The application is initialized from an empty repository; see the setup and security notes below.

## Quick start

1. Copy `.env.example` to `.env` and set a long, random `SESSION_SECRET`.
2. Create the host data directories: `sudo mkdir -p /var/lydsrv/Storage/lyd-files/state`.
3. Start the service: `podman compose -f podman-compose.yml up -d --build`. The managed files directory is bind-mounted from `/var/lydsrv/Storage/lyd-files`; Podman's `:U` option adjusts its ownership for the container's non-root UID (1000).
4. Open `http://localhost:8084`. The first visit prompts you to create the administrator account.

**Storage layout:** User-managed files and folders are stored on the host in `/var/lydsrv/Storage/lyd-files` and mounted inside the container at `/srv/files`. Application state, administrator credentials, and generated thumbnails are stored in `/var/lydsrv/Storage/lyd-files/state`, mounted at `/var/lib/lyd-files`. The app reserves this `state` directory and does not expose it in the file browser.

**Ownership note:** Podman's `:U` mount option recursively changes ownership of the host-side `/var/lydsrv/Storage/lyd-files` and `/var/lydsrv/Storage/lyd-files/state` directories to the UID/GID used by the container. This is needed because the app runs as a non-root user. If you need to preserve host-side ownership, pre-arrange compatible UID/GID ownership instead and remove `:U` from the `/srv/files` volume option.

Back up both the managed files directory and the application state directory.

## Features

- First-run administrator setup, cookie-based authentication, login throttling, and password changes that revoke other sessions
- Signed 12-hour sessions with optional Secure cookies for HTTPS deployments
- Browse folders, search within the current directory, and select multiple entries
- Upload files and directory trees from a browser
- Create folders, download files, copy, move, and delete entries
- Background copy/move/delete jobs with progress polling and cancellation
- Folder-level search, sorting, and paginated listings
- ZIP downloads for selected files and folders
- In-browser editing for common text/configuration formats with syntax highlighting and JSON formatting
- Image and video previews in the browser
- Responsive layout for desktop and mobile

## Configuration

See `.env.example`. `FILES_ROOT` and `STATE_DIR` are container paths; the host directory `/var/lydsrv/Storage/lyd-files` is mounted at `/srv/files`, and application state is mounted at `/var/lib/lyd-files`. `MAX_UPLOAD_BYTES` limits each uploaded file. The application intentionally does not expose arbitrary host paths.

## Security

Use a strong `SESSION_SECRET`, set `COOKIE_SECURE=1` when serving through HTTPS, and restrict network access. Login throttling is in-memory and the production server intentionally runs one worker so job tracking and throttling remain consistent. Sessions expire after 12 hours; changing the administrator password invalidates other active sessions. The editor uses CodeMirror language modes when its CDN assets are reachable; plain-text editing remains available if they are not. The app has no default credentials. The first administrator is created through the setup page. Do not mount sensitive host directories into the managed file volume. The editor is limited to an explicit set of text extensions and a configurable size limit.

## Verification

GitHub Actions runs Python API tests, a Playwright browser smoke test (first-run setup, folder creation, upload, JSON editing/saving, and search), and a production Containerfile build with Podman.

## Development

Run `python -m pip install -r requirements.txt` and `FILES_ROOT=./data/files STATE_DIR=./data/state SESSION_SECRET=development-only-secret uvicorn app.main:app --reload`. The production container runs as a non-root user.

## Current scope

Android/Kotlin folder synchronization is intentionally deferred, as specified in the project objective. The HTTP API can be extended with token-based device pairing in a later phase.
