#!/bin/bash
# Restaurar base de datos desde un backup
# Uso: ./restore_db.sh [archivo.sql]
#      ./restore_db.sh          <- lista los backups disponibles y pide elegir

set -e

BACKUP_DIR="$(dirname "$0")/backups/db"

# Si no se pasa argumento, listar y preguntar
if [ -z "$1" ]; then
  echo "Backups disponibles:"
  echo ""
  FILES=("$BACKUP_DIR"/*.sql)
  if [ ! -e "${FILES[0]}" ]; then
    echo "No hay backups en $BACKUP_DIR"
    exit 1
  fi
  for i in "${!FILES[@]}"; do
    SIZE=$(du -sh "${FILES[$i]}" | cut -f1)
    echo "  [$i] $(basename "${FILES[$i]}") ($SIZE)"
  done
  echo ""
  read -p "Número de backup a restaurar: " IDX
  BACKUP_FILE="${FILES[$IDX]}"
else
  BACKUP_FILE="$1"
fi

if [ ! -f "$BACKUP_FILE" ]; then
  echo "Error: archivo no encontrado: $BACKUP_FILE"
  exit 1
fi

echo ""
echo "ADVERTENCIA: Esto reemplazará TODOS los datos actuales con el backup:"
echo "  $(basename "$BACKUP_FILE")"
echo ""
read -p "¿Continuar? (escribe SI para confirmar): " CONFIRM

if [ "$CONFIRM" != "SI" ]; then
  echo "Cancelado."
  exit 0
fi

echo ""
echo "Restaurando..."

# Borrar datos actuales y restaurar
docker exec -i email_analyzer_db psql -U postgres -d email_analyzer \
  -c "TRUNCATE TABLE email_analyses RESTART IDENTITY CASCADE;" 2>/dev/null || true

docker exec -i email_analyzer_db psql -U postgres -d email_analyzer \
  < "$BACKUP_FILE"

ROWS=$(docker exec email_analyzer_db psql -U postgres -d email_analyzer -t -c "SELECT COUNT(*) FROM email_analyses;" | tr -d ' ')

echo ""
echo "✓ Restauración completada: $ROWS registros cargados"
