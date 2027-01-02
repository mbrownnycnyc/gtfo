# GTFO image: multi-stage Node 26 build (matches ANTEX deploy/Dockerfile).
# Build from the GTFO repo root: docker build -f deploy/Dockerfile -t gtfo:0.1 .
FROM node:26.4.0-bookworm-slim AS web
WORKDIR /src
COPY package.json package-lock.json ./
COPY web/package.json web/package.json
RUN npm ci --workspace=web --include-workspace-root --ignore-scripts=false
COPY web web
ARG BUILD_REV=""
RUN BUILD_REV="$BUILD_REV" npm --workspace=web run build

FROM node:26.4.0-bookworm-slim
ENV NODE_ENV=production GTFO_DATA_DIR=/data
WORKDIR /app
# openssl: the entrypoint generates a self-signed console certificate on first run
# (HTTPS is on by default). Keep the image minimal; clean the apt lists afterwards.
RUN apt-get update && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/*
COPY platform/src platform/src
COPY packs packs
COPY docker/ensure-tls.sh docker/ensure-tls.sh
COPY package.json package.json
COPY --from=web /src/web/dist web/dist
RUN chmod +x docker/ensure-tls.sh && mkdir -p /data /rules/fake && chown -R node:node /data /rules
USER node
VOLUME ["/data"]
EXPOSE 8960
# HTTPS by default: the healthcheck probes http:// and retries https:// on loopback.
HEALTHCHECK --interval=30s --timeout=6s --start-period=40s --retries=3 CMD ["node", "platform/src/healthcheck.ts", "http://127.0.0.1:8960/healthz"]
# ensure-tls.sh makes HTTPS the default, then execs: node platform/src/main.ts <role>.
ENTRYPOINT ["sh", "docker/ensure-tls.sh"]
CMD ["control"]
