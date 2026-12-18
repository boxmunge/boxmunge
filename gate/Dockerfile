# Same pinned Python base as the sample project. No pip or OS packages added.
FROM python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e
WORKDIR /app
COPY gate/__init__.py gate/__main__.py gate/app.py gate/client.py gate/security.py gate/wall_paths.py /app/gate/
COPY gate/static /app/gate/static
# The digest of the installed sources, from gate/.env, which
# bootstrap/gate-sources.sh writes on every install and restore. BuildKit can
# reuse a build context whose same-size files kept their mtime, so check what
# was copied and refuse a stale image rather than run it.
ARG BOXMUNGE_GATE_SOURCES
RUN set -eu; \
    want="${BOXMUNGE_GATE_SOURCES:?is not set: compose.yml reads it from gate/.env, which the gate source install writes}"; \
    have="$(cd /app/gate && find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -d' ' -f1)"; \
    [ "$have" = "$want" ] || { echo "The gate image's sources (digest $have) are not the installed ones ($want): Docker reused a stale build context. As supervisor, refresh it: sudo find /opt/boxmunge/gate -path /opt/boxmunge/gate/runtime -prune -o -type f -exec touch {} + && sudo systemctl restart boxmunge-gate.service" >&2; exit 1; }
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 65530:65530
EXPOSE 8000
ENTRYPOINT ["python", "-m", "gate"]
