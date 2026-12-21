#!/usr/bin/env bash
# Crea .env da .env.example con segreti casuali, per una prova su questo PC.
# Non sovrascrive un .env esistente. Funziona anche in Git Bash su Windows.
set -euo pipefail
cd "$(dirname "$0")"
[ -e .env ] && { echo ".env esiste già: non lo tocco."; exit 1; }
hex() { openssl rand -hex "$1"; }
SA="Sa-$(hex 12)-X9"          # SQL Server vuole maiuscole, minuscole, cifre e simboli
ADMIN_PASSWORD="Kw-$(hex 8)"
ADMIN_EMAIL="${1:-admin@example.com}"
sed -e "s|^MSSQL_SA_PASSWORD=.*|MSSQL_SA_PASSWORD=$SA|" \
    -e "s|^DB_APP_PASSWORD=.*|DB_APP_PASSWORD=$(hex 24)|" \
    -e "s|^SESSION_SECRET=.*|SESSION_SECRET=$(hex 32)|" \
    -e "s|^SUPERADMIN_EMAIL=.*|SUPERADMIN_EMAIL=$ADMIN_EMAIL|" \
    -e "s|^SUPERADMIN_PASSWORD=.*|SUPERADMIN_PASSWORD=$ADMIN_PASSWORD|" \
    .env.example > .env
chmod 600 .env
echo "Creato .env. Ora:  docker compose up -d --build"
echo "Poi apri https://localhost (certificato autofirmato: accetta l'avviso)"
echo "  email:    $ADMIN_EMAIL"
echo "  password: $ADMIN_PASSWORD   (anche in .env, SUPERADMIN_PASSWORD)"
echo "Le email (inviti, codici) sono nel log: docker compose logs -f backend"
