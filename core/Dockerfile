# syntax=docker/dockerfile:1.7
# MailForge Core — Multi-stage production image (ARM64 + AMD64 compatible)

FROM python:3.13-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

COPY --from=ghcr.io/astral-sh/uv:0.6 /uv /bin/uv

COPY pyproject.toml ./
COPY src ./src
COPY alembic.ini ./
COPY alembic ./alembic

RUN uv venv /opt/venv \
    && VIRTUAL_ENV=/opt/venv uv pip install --no-cache .

FROM python:3.13-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH"

RUN groupadd --system --gid 10001 mailforge \
    && useradd --system --uid 10001 --gid mailforge --create-home --home-dir /home/mailforge mailforge

WORKDIR /app

COPY --from=builder --chown=mailforge:mailforge /opt/venv /opt/venv
COPY --chown=mailforge:mailforge src ./src
COPY --chown=mailforge:mailforge alembic.ini ./
COPY --chown=mailforge:mailforge alembic ./alembic

USER mailforge

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)"

CMD ["uvicorn", "mailforge.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]
