# Multi-stage build for the self-service broker (FastAPI API + NATS worker).
# Build from the repo root so the osb/ directory is in context.

FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS deps
WORKDIR /app
# Exactly the packages, versions and hashes in requirements.lock (make -f
# osb/Makefile lock): pip refuses anything the lock does not name, and any
# download whose hash differs from the one locked.
COPY osb/requirements.lock ./
RUN pip install --no-cache-dir --require-hashes -r requirements.lock


FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
WORKDIR /app
COPY --from=deps /usr/local/lib/python3.12 /usr/local/lib/python3.12
COPY --from=deps /usr/local/bin/uvicorn   /usr/local/bin/uvicorn
# CVE-2026-103111 (pcre2, HIGH) is fixed in Debian's libpcre2-8-0
# 10.46-1~deb13u3, CVE-2026-109518 (apt, HIGH) in apt/libapt-pkg7.0
# 3.0.4, and CVE-2026-76844 (zlib, HIGH) in zlib1g
# 1:1.3.dfsg+really1.3.1-1+deb13u1, and CVE-2026-124851 (zstd, HIGH) in
# libzstd1 1.5.7+dfsg-1+deb13u1, CVE-2026-136270 (glibc, HIGH) in
# libc6/libc-bin 2.41-12+deb13u6, and CVE-2026-107494 and CVE-2026-124709
# (OpenSSL, HIGH) in libssl3t64/openssl/openssl-provider-legacy
# 3.5.10-1~deb13u1, and CVE-2026-150246 (shadow-utils, HIGH) in
# login.defs/passwd 1:4.17.5-0+deb13u1, all newer than the pinned base carries.
# Drop each once a base digest bump brings it.
RUN apt-get update \
 && apt-get install -y --no-install-recommends --only-upgrade libpcre2-8-0 apt libapt-pkg7.0 zlib1g libzstd1 \
      libc6 libc-bin libssl3t64 openssl openssl-provider-legacy login.defs passwd \
 && rm -rf /var/lib/apt/lists/*
COPY osb/ .
# The broker's modules are plain files in /app, importable from any directory.
ENV PYTHONPATH=/app
RUN useradd -r -u 1001 appuser
USER appuser
EXPOSE 8080
# Default CMD runs the API server. Override to ["python", "-m", "worker"]
# for the worker Deployment.
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8080", "--workers", "2"]
