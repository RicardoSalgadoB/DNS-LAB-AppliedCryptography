#!/bin/sh
# Genera el árbol DNSSEC de un dominio como imagen (PNG/SVG) y como texto.
# Uso: entrypoint.sh <dominio>
# Variables de entorno:
#   RESOLVER  (obligatoria) IP del recursive resolver a sondear
#   FORMAT    png | svg | pdf   (por defecto: png)
#   ANCESTOR  zona desde la que se analiza (por defecto "." = desde la raíz)
#   TRUST_FROM_RESOLVER  1 = usa como trust anchor la KSK de la raíz que sirve
#                        el propio resolver (laboratorio con raíz propia).
#                        0 = usa los anclas por defecto de DNSViz (raíz IANA).
set -eu

TARGET="${1:?Uso: entrypoint.sh <dominio>}"
RESOLVER="${RESOLVER:?Define la variable RESOLVER (IP del resolver)}"
FORMAT="${FORMAT:-png}"
ANCESTOR="${ANCESTOR:-.}"
TRUST_FROM_RESOLVER="${TRUST_FROM_RESOLVER:-1}"

NAME="$(echo "$TARGET" | tr -d '.' | tr '/' '_')"
JSON="/out/${NAME}.json"
TRUST_ARGS=""

# 1) Trust anchor: KSK (flags 257) de la raíz que sirve el resolver del laboratorio
if [ "$TRUST_FROM_RESOLVER" = "1" ]; then
  dig +short +time=3 +tries=2 @"$RESOLVER" . DNSKEY \
    | awk '$1==257 {print ". IN DNSKEY " $0}' > /out/trusted-keys.txt
  if [ ! -s /out/trusted-keys.txt ]; then
    echo "ERROR: el resolver $RESOLVER no devolvió ninguna KSK para la raíz." >&2
    exit 1
  fi
  TRUST_ARGS="-t /out/trusted-keys.txt"
  echo ">> Trust anchor tomado de $RESOLVER:"; cat /out/trusted-keys.txt
fi

# 2) Sondeo: consulta las zonas desde ANCESTOR hasta el objetivo
echo ">> Sondeando $TARGET vía $RESOLVER ..."
dnsviz probe -s "$RESOLVER" -a "$ANCESTOR" -o "$JSON" "$TARGET"

# 3) Imagen del árbol de confianza
# shellcheck disable=SC2086
dnsviz graph -r "$JSON" $TRUST_ARGS -T "$FORMAT" -o "/out/${NAME}.${FORMAT}"

# 4) Versión en texto (también se muestra por pantalla)
# shellcheck disable=SC2086
dnsviz print -r "$JSON" $TRUST_ARGS | tee "/out/${NAME}.txt"

echo ">> Listo. Archivos en ./dnssec-viz/out : ${NAME}.${FORMAT}, ${NAME}.txt, ${NAME}.json"