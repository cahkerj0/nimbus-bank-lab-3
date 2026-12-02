# Nimbus Bank lab — intentionally vulnerable build
# Node 22.5+ is required for the built-in node:sqlite module.
FROM node:22-alpine

ENV NODE_ENV=production \
    PORT=3000 \
    HOST=0.0.0.0 \
    DB_PATH=/data/nimbus.db

WORKDIR /app
COPY package.json server.js ./
RUN mkdir -p /data

# No npm install: there are zero runtime dependencies.
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

# This image runs as root with DB_PATH under /data, so the root-owned-database
# failure that the installer guards against cannot occur here. If you bind-mount
# a directory owned by someone else, the container will still report healthy
# (health is read-only) and answer 500 on /api/pay — make the mount writable.

CMD ["node", "server.js"]
