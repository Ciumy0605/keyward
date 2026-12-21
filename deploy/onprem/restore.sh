#!/usr/bin/env bash
# Ripristino da backup.sh (o da un .bak qualsiasi, es. il primo caricamento).
#
#   ./restore.sh backups/keyward-20261102-021500.bak.gz [backups/content-20261102-021500.tar.gz]
#
# SOVRASCRIVE il database e (se passato) il contenuto dei file. Il backend
# viene fermato durante il ripristino e riavviato alla fine.
# File .gpg: decifrarli prima con  gpg -d --passphrase-file F file.gpg > file
set -euo pipefail
cd "$(dirname "$0")"
# .env è nel formato di docker compose, non uno script shell (valori con
# spazi senza virgolette): si leggono solo le variabili che servono.
envget() { sed -n "s/^$1=//p" .env | tail -1 | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/"; }
MSSQL_SA_PASSWORD=$(envget MSSQL_SA_PASSWORD)
DB_NAME=$(envget DB_NAME)

BAK=${1:?uso: restore.sh <file.bak[.gz]> [content.tar.gz]}
CONTENT=${2:-}
DB_NAME=${DB_NAME:-keyward}
export SQLCMDPASSWORD="$MSSQL_SA_PASSWORD"
sql() {
  docker compose exec -T -e SQLCMDPASSWORD db \
    /opt/mssql-tools18/bin/sqlcmd -C -b -S localhost -U sa -Q "$1"
}

read -r -p "Sovrascrivere il database '$DB_NAME'${CONTENT:+ e il contenuto dei file}? Scrivi SI: " ok
[ "$ok" = "SI" ] || { echo "annullato"; exit 1; }

docker compose stop backend

TMP=/var/opt/mssql/backup/restore.bak
docker compose exec -T db mkdir -p /var/opt/mssql/backup
case "$BAK" in
  *.gz) gunzip -c "$BAK" | docker compose exec -T db sh -c "cat > $TMP" ;;
  *)    docker compose exec -T db sh -c "cat > $TMP" < "$BAK" ;;
esac

# MOVE: i nomi logici dei file dipendono dal server di origine, i percorsi fisici
# vanno sempre in /var/opt/mssql/data.
MOVES=$(docker compose exec -T -e SQLCMDPASSWORD db /opt/mssql-tools18/bin/sqlcmd -C -b -S localhost -U sa -h -1 -W \
  -Q "SET NOCOUNT ON; RESTORE FILELISTONLY FROM DISK = N'$TMP'" -s '|' \
  | awk -F'|' -v db="$DB_NAME" 'NF>2 { if ($3 == "L") ext = "ldf"; else ext = (d++ ? d ".ndf" : "mdf");
        printf "MOVE N'"'"'%s'"'"' TO N'"'"'/var/opt/mssql/data/%s_%s.%s'"'"', ", $1, db, $1, ext }')

sql "IF DB_ID(N'$DB_NAME') IS NOT NULL ALTER DATABASE [$DB_NAME] SET SINGLE_USER WITH ROLLBACK IMMEDIATE"
sql "RESTORE DATABASE [$DB_NAME] FROM DISK = N'$TMP' WITH ${MOVES} REPLACE, CHECKSUM, RECOVERY"
sql "ALTER DATABASE [$DB_NAME] SET MULTI_USER"
docker compose exec -T db rm -f "$TMP"

if [ -n "$CONTENT" ]; then
  docker compose run --rm --no-deps -T -u 0 --entrypoint sh backend \
    -c 'find /data/content -mindepth 1 -delete && tar xzf - -C /data/content && chown -R keyward /data/content' < "$CONTENT"
fi

# Riallinea il login applicativo (il .bak porta un utente con il SID del server
# di origine) e riavvia.
docker compose up -d db-init backend
echo "ripristino completato"
