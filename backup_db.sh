#!/bin/bash
# Backup manual de la base de datos
# Uso: ./backup_db.sh [nombre_opcional]

set -e

BACKUP_DIR="$(dirname "$0")/backups/db"
mkdir -p "$BACKUP_DIR"

LABEL="${1:-manual}"
FILENAME="$BACKUP_DIR/backup_$(date +%Y%m%d_%H%M%S)_${LABEL}.sql"

echo "Creando backup: $FILENAME"

docker exec email_analyzer_db pg_dump \
  -U postgres \
  email_analyzer > "$FILENAME"

SIZE=$(du -sh "$FILENAME" | cut -f1)
ROWS=$(docker exec email_analyzer_db psql -U postgres -d email_analyzer -t -c "SELECT COUNT(*) FROM email_analyses;" | tr -d ' ')

echo ""
echo "✓ Backup completado"
echo "  Archivo : $FILENAME"
echo "  Tamaño  : $SIZE"
echo "  Análisis: $ROWS registros"
echo ""
echo "Backups disponibles:"
ls -lh "$BACKUP_DIR"/*.sql 2>/dev/null | awk '{print "  " $NF " (" $5 ")"}'
