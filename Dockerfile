# syntax=docker/dockerfile:1

# ============================================================================
# Multi-Stage Production Dockerfile: Zero-Trust Enterprise RAG
# Hardened, minimal footprint, running as unprivileged non-root user (UID 10001)
# ============================================================================

# ----------------------------------------------------------------------------
# Stage 1: Build & Dependency Wheel Compilation
# ----------------------------------------------------------------------------
FROM python:3.11-slim AS builder

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# uv is ~5-10x faster than pip for resolution and install. It's already a
# pinned dependency in requirements.txt; install it once here, then use it
# for everything else. BuildKit cache mounts keep both pip's and uv's wheel
# caches across builds so unchanged requirements reinstall in seconds.
RUN pip install --no-cache-dir uv

COPY requirements.txt .

RUN --mount=type=cache,target=/root/.cache/pip \
    --mount=type=cache,target=/root/.cache/uv \
    uv pip install --user -r requirements.txt

# ----------------------------------------------------------------------------
# Stage 2: Hardened Runtime Container
# ----------------------------------------------------------------------------
FROM python:3.11-slim AS runner

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/home/appuser/.local/bin:$PATH" \
    PYTHONPATH="/app:$PYTHONPATH"

# Install minimal runtime dependencies and curl for health probes
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Create unprivileged application user
RUN groupadd -g 10001 appgroup && \
    useradd -u 10001 -g appgroup -m -s /bin/bash appuser

WORKDIR /app

# Copy installed Python packages from builder
COPY --from=builder --chown=appuser:appgroup /root/.local /home/appuser/.local

# Copy application source code
COPY --chown=appuser:appgroup . /app

# Copy the start‑services wrapper script
COPY start-services.sh /usr/local/bin/start-services.sh
RUN chmod +x /usr/local/bin/start-services.sh

# Switch to non-root user
USER appuser

# Expose FastAPI (8000) and Streamlit (8501)
EXPOSE 8000 8501

# Liveness / Readiness Health Check
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:8000/healthz || exit 1

# Default entry point: runs both the FastAPI/MCP server and the Streamlit UI
CMD ["start-services.sh"]
