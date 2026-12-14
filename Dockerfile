# Multi-stage non-root image supporting API server, export worker, and platform sync worker
# Pass --build-arg PYTHON_IMAGE=python:3.11-slim@sha256:... in CI for digest-pinned base builds.
ARG PYTHON_IMAGE=python:3.11-slim
FROM ${PYTHON_IMAGE} AS builder

WORKDIR /build
ENV PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

COPY requirements.txt .
COPY --from=platform_common /packages/platform-core ./platform-core
COPY --from=platform_common /constraints/platform-constraints.txt ./platform-constraints.txt
RUN pip wheel --no-cache-dir --wheel-dir /wheels -c ./platform-constraints.txt -r requirements.txt ./platform-core

FROM ${PYTHON_IMAGE} AS runtime

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/home/appuser/.local/bin:${PATH}"

RUN groupadd --gid 10001 appgroup && \
    useradd --uid 10001 --gid appgroup --shell /usr/sbin/nologin --create-home appuser && \
    mkdir -p /app/data/exports /var/data/snapshots && \
    chown -R appuser:appgroup /app/data /var/data/snapshots

COPY --from=builder /wheels /wheels
COPY requirements.txt .
RUN pip install --no-cache-dir --no-index --find-links=/wheels -r requirements.txt && \
    rm -rf /wheels

COPY src ./src
COPY openapi ./openapi
COPY scripts/migrate_sqlite.py ./scripts/migrate_sqlite.py

USER 10001:10001
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health/live')"]

# Override CMD with ["python", "-m", "src.worker"] or add --sync-forever for warehouse sync.
CMD ["uvicorn", "src.main:app", "--host", "0.0.0.0", "--port", "8000"]
