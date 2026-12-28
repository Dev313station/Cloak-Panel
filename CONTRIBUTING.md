# Contributing

Thanks for taking a look. This project is small and keeps a strict,
low-dependency style; please match it.

## Ground rules

1. **Authorization first.** Nothing in this project may weaken the human
   approval gate for `journal` / `system_logs`, the protected-prefix list, the
   token check, the service allow-list, or the no-shell execution rule.
2. **Minimal changes.** Smallest complete change that solves the problem; no
   speculative options or new dependencies.
3. **Tests first.** Every backend change needs a unit test in
   `backend/tests/`. Installer changes need a check in
   `backend/tests/test_install.py` (`bash -n`, file contracts, read-only verify).
4. **Bilingual UI.** Every Arabic string must exist in `frontend/src/i18n.ts`
   with an English entry; `npm run check:i18n` must pass.
5. **English + Arabic docs.** Update both `README.md` and `README.ar.md` when
   user-facing behavior changes.

## Working on the backend

```bash
cd backend
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

## Working on the frontend

```bash
cd frontend
npm install
npm run check:i18n
npm run dev          # http://localhost:5174 with /api proxied to 127.0.0.1:8788
npm run build
```

## Installer expectations

- Phases are run with sudo: `10` (tools, firejail profiles, proxychains),
  `70` (backend, venv, token), `80` (UI, API unit, CLI, desktop entry),
  `85` (daily update watch + 60s notify timer), `90` (read-only verification).
- Phase `90` must never toggle concealment layers, clean logs, or start/stop
  services — only read state. Its only POSTs are the two invalid probes
  (`/api/trace/run`, `/api/trace/approve`) that must be rejected with `422`.
- Manifests are written at runtime to
  `/var/lib/cloak-panel/manifests/<phase>.manifest`, never into the checkout.
- Any path added to the installer must match `backend/app/config.py`.

## Pull requests

- Keep commits focused and describe *why* in the message.
- Run `make verify` before opening a PR; CI runs the same gates plus the
  frontend build.
- Do not commit tokens, keys, evidence files, or runtime manifests
  (`/var/lib/cloak-panel/manifests/`).
