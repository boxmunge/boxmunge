FROM python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e
WORKDIR /app
COPY plugins/dev_server.py plugins/dev_preview.py plugins/http_refusal.py plugins/routes.py plugins/server.py plugins/server_assets.py plugins/dashboard_layouts.py plugins/layout_store.py plugins/theme_relay.py plugins/local_session.py plugins/wall_cache.py plugins/wall_api.py plugins/wall_assets.py plugins/wall_guard.py plugins/wall_theme.py plugins/wall_views.py /app/plugins/
COPY gate/wall_paths.py /app/gate/
COPY gate/static/themes.json /app/gate/static/
COPY plugins/dashboard-starter/ /app/plugins/dashboard-starter/
# The published manifest requests observe on all projects; operators grant actions separately.
COPY plugins/dashboard-starter/manifest.yml /boxmunge/manifest.yml
LABEL org.opencontainers.image.source="https://github.com/boxmunge/boxmunge"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 BOXMUNGE_STARTER=dashboard-starter
USER 62000:62000
EXPOSE 8000
ENTRYPOINT ["python", "-m", "plugins.server"]
