#!/bin/bash
set -e

echo "🔧 Instalando Email Threat Analyzer..."
echo ""

# Detener y limpiar
echo "1. Limpiando instalación anterior..."
docker compose down -v 2>/dev/null || true
docker system prune -f

# Crear directorio
echo "2. Creando directorio de uploads..."
mkdir -p /tmp/email_uploads

# Build sin caché
echo "3. Construyendo imágenes (5-7 min)..."
docker compose build --no-cache

# Iniciar
echo "4. Iniciando servicios..."
docker compose up -d

echo ""
echo "✅ Instalación completada"
echo ""
echo "Espera 30 segundos y abre: http://localhost:5173"
echo ""
echo "Ver logs: docker compose logs -f backend"
