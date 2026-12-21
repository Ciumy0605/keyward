# Frontend KeyWard on-prem. Build context: frontend/ (vedi docker-compose.yml).
FROM node:20-bookworm-slim AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
# Vuoto = /api relativo, stessa origine (come sulla Static Web App).
ENV VITE_API_URL=""
RUN npm run build

FROM nginx:1.30-alpine
# Correzioni di sicurezza di Alpine a ogni build, poi openssl per 10-tls.sh.
RUN apk upgrade --no-cache && apk add --no-cache openssl
COPY --from=build /src/dist /usr/share/nginx/html
# Eseguito dall'entrypoint di nginx prima dell'avvio: i certificati di TLS_DIR
# se ci sono, altrimenti un autofirmato per localhost (il browser avvisa).
RUN printf '%s\n' \
      '#!/bin/sh' \
      'set -e' \
      'mkdir -p /etc/nginx/tls' \
      'if [ -s /etc/nginx/certs/fullchain.pem ] && [ -s /etc/nginx/certs/privkey.pem ]; then' \
      '  cp /etc/nginx/certs/fullchain.pem /etc/nginx/certs/privkey.pem /etc/nginx/tls/' \
      'elif [ ! -s /etc/nginx/tls/fullchain.pem ]; then' \
      '  echo "10-tls.sh: nessun certificato in TLS_DIR, ne genero uno autofirmato per localhost"' \
      '  openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj /CN=localhost -addext subjectAltName=DNS:localhost,IP:127.0.0.1 -keyout /etc/nginx/tls/privkey.pem -out /etc/nginx/tls/fullchain.pem 2>/dev/null' \
      'fi' \
      > /docker-entrypoint.d/10-tls.sh \
 && chmod 755 /docker-entrypoint.d/10-tls.sh
# nginx.conf, security-headers.conf e i certificati sono montati dal compose.
