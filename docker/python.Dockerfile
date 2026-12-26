# Shared image for the backend and the mock MCP server.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# OpenCV (pulled in by RapidOCR, Layer 1) needs these shared libraries on slim images.
RUN apt-get update && apt-get install -y --no-install-recommends libgl1 libglib2.0-0     && rm -rf /var/lib/apt/lists/*

# torch from the CPU-only index: the default wheel bundles CUDA (several GB) this stack never uses.
RUN pip install --index-url https://download.pytorch.org/whl/cpu torch==2.5.1

COPY requirements-runtime.txt .
RUN pip install -r requirements-runtime.txt

COPY attacks/ attacks/
COPY docker/warm_judge.py docker/warm_judge.py
COPY audit/ audit/
COPY backend/ backend/
COPY capability/ capability/
COPY config/ config/
# Layer 6 IsolationForest artifacts and the Layer 2b FAISS index + metadata.
COPY models/ models/
COPY data/processed/faiss.index data/processed/faiss_meta.jsonl data/processed/
COPY mock_server/ mock_server/
COPY policy/ policy/
COPY workers/ workers/
# Layer 1.5 loads canonicalize.py from training/ by path.
COPY training/canonicalize.py training/canonicalize.py
# Layer 0 mTLS material is generated at start by the certs service (never baked into the image).
COPY tools/make_core_certs.py tools/make_core_certs.py
COPY tools/make_tls_certs.py tools/make_tls_certs.py
# End-to-end check of Layer 0 with a real MCP client (run with docker compose run, see the file).
COPY tools/core_e2e.py tools/core_e2e.py

RUN mkdir -p /data
