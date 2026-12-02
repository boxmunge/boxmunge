FROM python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt

COPY admin_auth.py admin_pages.py app.py backup_db.py circuit_breaker.py db.py db_schema.py \
     failure_alert.py failure_store.py passkey_routes.py prefix_store.py release_catalog.py \
     request_limits.py retention.py stats_page.py webauthn_store.py ./
COPY releases.json .
COPY static/ static/

# Run as a fixed numeric user: boxmunge 0.11 compares it with the owner of
# the check-data volume, which a name cannot be.
RUN adduser -D -u 10001 app && mkdir -p /data && chown app /data
USER 10001:10001
EXPOSE 8147

# Migrate the database (and run the first sweep) once, before any worker
# starts: workers only check the schema version. Not --preload: per-worker
# state (check counter, sweeper thread) must be created after the fork.
# gunicorn's access log (stdout, so the container log) records each
# request's full client address, like the Caddy proxy's access log; the
# privacy statement in static/index.html says so. --no-control-socket: gunicorn
# 25.1+ otherwise opens a runtime control socket under $HOME/.gunicorn, which
# the read-only root filesystem refuses (an ERROR on every start).
# gthread: a request waiting on its client costs one of 64 threads, not one of
# two workers. Nothing here bounds a request's duration (--timeout only
# restarts a worker whose main thread stops responding); the body wait is
# bounded in the app (request_limits.bound_body_read) and slow headers by the
# proxy's header timeout.
CMD ["sh", "-c", "python db_schema.py /data/checks.db && exec gunicorn --bind 0.0.0.0:8147 --workers 2 --worker-class gthread --threads 32 --timeout 30 --no-control-socket --access-logfile - 'app:create_app()'"]
