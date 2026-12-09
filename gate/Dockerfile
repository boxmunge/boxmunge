# Same pinned Python base as the sample project. No pip or OS packages added.
FROM python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e
WORKDIR /app
COPY gate/__init__.py gate/__main__.py gate/app.py gate/client.py gate/security.py /app/gate/
COPY gate/static /app/gate/static
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 65530:65530
EXPOSE 8000
ENTRYPOINT ["python", "-m", "gate"]
