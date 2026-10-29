# Local dashboard demo

This is a loopback-only viewer account for trying the Phase 6 console. It is
not a hosted Supabase user. The local Auth fixture issues an asymmetric JWT;
the normal operator API validates its signature, issuer, audience and subject,
then applies the existing `viewer` role. The API uses the disposable
`adis_test` PostgreSQL database, with dry-run enabled and lab mode disabled.

## Start

1. Start the repository's disposable PostgreSQL test container and apply the
   current migrations. The existing `.env` must contain `TEST_POSTGRES_PASSWORD`.
2. Install the Python workspace into `.venv` and run `npm ci` in `frontend/`.
3. Once, run `\.venv\Scripts\python.exe scripts\setup_local_demo.py` from the
   repository root. This creates a random password and signing key in ignored
   `.verification/demo/`, plus ignored `frontend/.env.local`. It refuses to
   replace an existing account or frontend environment file.
4. Run `powershell -File scripts\run_local_dashboard_demo.ps1` from the root.
   Keep that terminal open; Ctrl+C stops the three demo processes.
5. Open <http://127.0.0.1:3000/> and use the email and password in
   `.verification/demo/credentials.txt`.

## Real pipeline data

To see what the running pipeline has stored, start the demo with
`powershell -File scripts\run_local_dashboard_demo.ps1 -Database configured`.
The operator API then reads the database configured in `.env` (`SUPABASE_DB_URL`,
for example the hosted Supabase project the Docker pipeline writes to) instead of
`adis_test`, in the `development` environment. Authentication, the read-only
`viewer` role, dry-run and disabled lab mode are unchanged, so the console cannot
alter anything there. The disposable test container is not needed in this mode.
Against a distant hosted region expect a few seconds per page.

## Admin role and the control worker

`-Role admin` maps the local account to `admin` (default `viewer`; `analyst` also exists),
which unlocks connecting networks, training, model activation and service control.
`-ControlWorker` also starts `python -m apps.control_worker`, which executes those requests
on this machine (log: `.verification/demo/worker.log`):

```bash
powershell -File scripts\run_local_dashboard_demo.ps1 -Database configured -Role admin -ControlWorker
```

These options act on the configured database and this machine's Docker services, so use
them deliberately; the default viewer demo stays read-only.

## Workspaces and connecting your network

The console opens in the account's own workspace, which starts empty: its overview offers
**Connect my network**, which registers the network this computer is on and starts its
sensor (see [CONTROL_PLANE.md](CONTROL_PLANE.md#workspaces-each-account-sees-only-its-own-networks)).
That needs `-Role admin -ControlWorker`. Replayed and test data has no network, so it is
in the **Lab** workspace: an admin picks it in the selector at the top of the sidebar. In
`-Database test` mode the sensor's events go through the Docker pipeline to the database
configured in `.env`, so the test database never sees them arrive.

The current local account is `demo.viewer@adis.invalid`. It can read the
dashboard, events, threats and audit history in the disposable database. It
cannot approve, reject or execute responses. The browser marks the session
**LOCAL DEMO**. If the disposable database is reset, the dashboard may be
empty; that does not change authentication.

The demo Auth server is deliberately limited to `127.0.0.1:54321` and refuses
to start in staging or production. The operator API and Next.js demo server
also bind to loopback. Do not deploy this Auth fixture or reuse its credentials
outside the local test environment.
