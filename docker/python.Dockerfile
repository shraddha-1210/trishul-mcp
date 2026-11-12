# Shared image for the backend and the mock MCP server.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY requirements-runtime.txt .
RUN pip install -r requirements-runtime.txt

COPY attacks/ attacks/
COPY docker/warm_judge.py docker/warm_judge.py
COPY audit/ audit/
COPY backend/ backend/
COPY mock_server/ mock_server/
COPY policy/ policy/
COPY workers/ workers/
# Layer 1.5 loads canonicalize.py from training/ by path.
COPY training/canonicalize.py training/canonicalize.py

RUN mkdir -p /data
