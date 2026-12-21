#!/usr/bin/env bash
# Backup completo di KeyWard on-prem: database (.bak con CHECKSUM, verificato)
# + contenuto cifrato dei file. Da cron, sull'host, dalla cartella deploy/onprem:
#
#   15 2 * * *  cd /opt/keyward/deploy/onprem && ./backup.sh >> backups/backup.log 2>&1
#
# SQL Server Express non ha SQL Agent né compressione dei backup: lo schedule
# lo fa cron e la compressione gzip.
set -euo pipefail
cd "$(dirname "$0")"
# .env è nel formato di docker compose, non uno script shell (valori con
# spazi senza virgolette): si leggono solo le variabili che servono.
envget() { sed -n "s/^$1=//p" .env | tail -1 | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/"; }
MSSQL_SA_PASSWORD=$(envget MSSQL_SA_PASSWORD)
DB_NAME=$(envget DB_NAME)
BACKUP_DIR=$(envget BACKUP_DIR)
BACKUP_KEEP_DAYS=$(envget BACKUP_KEEP_DAYS)
BACKUP_PASSPHRASE_FILE=$(envget BACKUP_PASSPHRASE_FILE)

DB_NAME=${DB_NAME:-keyward}
BACKUP_DIR=${BACKUP_DIR:-./backups}
KEEP_DAYS=${BACKUP_KEEP_DAYS:-14}
STAMP=$(date +%Y%m%d-%H%M%S)
BAK="$DB_NAME-$STAMP.bak"
mkdir -p "$BACKUP_DIR"

# La password passa per l'ambiente, non per la riga di comando (ps la mostrerebbe).
export SQLCMDPASSWORD="$MSSQL_SA_PASSWORD"
sql() {
  docker compose exec -T -e SQLCMDPASSWORD db \
    /opt/mssql-tools18/bin/sqlcmd -C -b -S localhost -U sa -Q "$1"
}

echo "[$(date -Is)] backup $DB_NAME -> $BAK"
docker compose exec -T db mkdir -p /var/opt/mssql/backup
sql "BACKUP DATABASE [$DB_NAME] TO DISK = N'/var/opt/mssql/backup/$BAK' WITH CHECKSUM, INIT"
sql "RESTORE VERIFYONLY FROM DISK = N'/var/opt/mssql/backup/$BAK' WITH CHECKSUM"
docker compose cp "db:/var/opt/mssql/backup/$BAK" "$BACKUP_DIR/$BAK"
docker compose exec -T db rm -f "/var/opt/mssql/backup/$BAK"
gzip -f "$BACKUP_DIR/$BAK"

docker compose exec -T backend tar czf - -C /data/content . > "$BACKUP_DIR/content-$STAMP.tar.gz"

if [ -n "${BACKUP_PASSPHRASE_FILE:-}" ]; then
  for f in "$BACKUP_DIR/$BAK.gz" "$BACKUP_DIR/content-$STAMP.tar.gz"; do
    gpg --batch --yes --pinentry-mode loopback --passphrase-file "$BACKUP_PASSPHRASE_FILE" \
      --symmetric --cipher-algo AES256 -o "$f.gpg" "$f"
    rm -f "$f"
  done
fi

# Retention: solo i file di backup di questo script, più vecchi di KEEP_DAYS.
find "$BACKUP_DIR" -maxdepth 1 -type f \
  \( -name "$DB_NAME-*.bak.gz*" -o -name "content-*.tar.gz*" \) -mtime +"$KEEP_DAYS" -print -delete

echo "[$(date -Is)] ok: $(ls -1 "$BACKUP_DIR" | grep -c "$STAMP") file in $BACKUP_DIR"
