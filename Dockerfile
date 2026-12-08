FROM node:24-alpine

LABEL org.opencontainers.image.title="Chaperone" \
      org.opencontainers.image.description="Share your Proton VPN connections with your family, one device each." \
      org.opencontainers.image.source="https://github.com/kashcotton/chaperone" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

COPY src ./src
COPY public ./public

RUN mkdir -p /data && chown -R node:node /data

USER node

ENV NODE_ENV=production \
    PORT=3080 \
    HOST=0.0.0.0 \
    DATA_DIR=/data

EXPOSE 3080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:3080/api/health || exit 1

STOPSIGNAL SIGTERM

CMD ["node", "src/server.js"]
