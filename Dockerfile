FROM node:24-slim

WORKDIR /app
ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=8787
ENV SKYLIGHT_DB_PATH=/app/data/skylight.sqlite

COPY package.json ./
COPY server.js ./
COPY README.md ./
COPY public ./public

RUN mkdir -p /app/data
VOLUME ["/app/data"]
EXPOSE 8787

CMD ["node", "server.js"]
