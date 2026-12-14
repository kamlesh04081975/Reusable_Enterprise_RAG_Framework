FROM ghcr.io/astral-sh/uv:python3.12-bookworm AS base

WORKDIR /app

# Copy configuration files
COPY pyproject.toml uv.lock ./

# UV_COMPILE_BYTECODE for generating .pyc files -> faster application startup.
# UV_LINK_MODE=copy to silence warnings about not being able to use hard links
# since the cache and sync target are on separate file systems.
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy

# Install dependencies.
# uv.lock is configured to resolve CPU-only torch wheels from PyTorch's CPU index,
# so no CUDA/NVIDIA libraries are pulled in (~2GB saved vs default PyPI CUDA wheels).
# `uv lock` is a no-op when uv.lock already matches pyproject.toml; it only re-resolves if you
# added dependencies without re-locking (run `uv lock` locally and commit to keep builds reproducible).
RUN --mount=type=cache,target=/root/.cache/uv \
    uv lock && uv sync --frozen --no-dev

# Copy source code and framework configuration (IAM seed, ABAC policies, FinOps prices)
COPY src /app/src
COPY config /app/config

FROM python:3.12.8-slim AS final

EXPOSE 8000

# PYTHONUNBUFFERED=1 to disable output buffering
ENV PYTHONUNBUFFERED=1
ARG VERSION=0.1.0
ENV APP_VERSION=$VERSION

WORKDIR /app

# Install runtime system dependencies for Docling PDF parsing
# Docling's poppler bindings require X11 client libraries at runtime
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        libxcb1 \
        libx11-6 \
        libpq-dev \
        poppler-utils \
        tesseract-ocr \
        libgl1 \
        libglib2.0-0 \
    && rm -rf /var/lib/apt/lists/*

# Copy the virtual environment from the base stage
COPY --from=base /app /app

# Add virtual environment to PATH
ENV PATH="/app/.venv/bin:$PATH"

# Zero trust / least privilege: run as an unprivileged user
RUN useradd --uid 10001 --create-home appuser && mkdir -p /app/data && chown -R appuser /app/data
USER 10001

# Run the application
CMD ["uvicorn", "src.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "4", "--proxy-headers"]