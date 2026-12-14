# Multi-stage production-hardened Drishti API image (Phase F)
FROM python:3.11-slim AS builder

WORKDIR /build
COPY requirements.txt .
RUN pip wheel --no-cache-dir --wheel-dir /wheels -r requirements.txt

FROM python:3.11-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    curl \
    ca-certificates \
    gosu \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 drishti \
    && useradd --uid 10001 --gid 10001 --create-home --shell /bin/sh drishti

WORKDIR /app
COPY --from=builder /wheels /wheels
COPY requirements.txt .
RUN pip install --no-cache-dir --no-index --find-links=/wheels -r requirements.txt \
    && rm -rf /wheels

# Production image ships application source only (excludes tests/)
COPY drishti ./drishti
COPY entrypoint.sh /usr/local/bin/drishti-entrypoint.sh
RUN sed -i 's/\r$//' /usr/local/bin/drishti-entrypoint.sh \
    && chmod 0755 /usr/local/bin/drishti-entrypoint.sh \
    && mkdir -p /var/lib/drishti \
    && chown -R drishti:drishti /app /var/lib/drishti

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/health/ready || exit 1

ENTRYPOINT ["/usr/local/bin/drishti-entrypoint.sh"]
CMD ["uvicorn", "drishti.main:app", "--host", "0.0.0.0", "--port", "8000"]
