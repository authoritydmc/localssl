#!/usr/bin/env bash
set -euo pipefail

ROOT_CA_DIR="/home/ubuntu/.localssl"
ROOT_CA_CERT="${ROOT_CA_DIR}/rootCA.pem"
ROOT_CA_KEY="${ROOT_CA_DIR}/rootCA-key.pem"

if [[ ! -f "$ROOT_CA_CERT" || ! -f "$ROOT_CA_KEY" ]]; then
  echo "Error: Root CA not found in ${ROOT_CA_DIR}."
  exit 1
fi

# Detect default LAN IP
DETECTED_IP=$(ip -4 route get 8.8.8.8 2>/dev/null | awk '{print $7}' | head -n1 || hostname -I | awk '{print $1}')
LAN_IP="${1:-$DETECTED_IP}"
OUT_DIR="${2:-./certs}"

if [[ -z "$LAN_IP" ]]; then
  LAN_IP="127.0.0.1"
fi

SSLiP_DOMAIN="${LAN_IP}.sslip.io"

echo "=================================================="
echo "🔐 Generating Multi-Device SSL Certificate"
echo "=================================================="
echo "▶ LAN IP:        ${LAN_IP}"
echo "▶ Domain:        ${SSLiP_DOMAIN}"
echo "▶ Wildcard:      *.${SSLiP_DOMAIN}"
echo "▶ Output Dir:    ${OUT_DIR}"
echo "=================================================="

mkdir -p "${OUT_DIR}"

CNF_FILE="${OUT_DIR}/openssl-san.cnf"
cat > "${CNF_FILE}" <<EOF
[req]
distinguished_name = req_distinguished_name
req_extensions = v3_req
prompt = no

[req_distinguished_name]
CN = ${SSLiP_DOMAIN}
O = Local Development
OU = Dev SSL

[v3_req]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = localhost
DNS.2 = ${SSLiP_DOMAIN}
DNS.3 = *.${SSLiP_DOMAIN}
DNS.4 = *.localhost
IP.1 = 127.0.0.1
IP.2 = ${LAN_IP}
EOF

# 1. Generate private key & CSR
openssl req -new -newkey rsa:2048 -nodes \
  -keyout "${OUT_DIR}/server-key.pem" \
  -out "${OUT_DIR}/server.csr" \
  -config "${CNF_FILE}"

# 2. Sign certificate with Root CA
openssl x509 -req \
  -in "${OUT_DIR}/server.csr" \
  -CA "${ROOT_CA_CERT}" \
  -CAkey "${ROOT_CA_KEY}" \
  -CAcreateserial \
  -out "${OUT_DIR}/server.pem" \
  -days 825 \
  -sha256 \
  -extfile "${CNF_FILE}" \
  -extensions v3_req

# 3. Create fullchain (server cert + root CA)
cat "${OUT_DIR}/server.pem" "${ROOT_CA_CERT}" > "${OUT_DIR}/fullchain.pem"

# 4. Create PKCS12 keystore for Java (Spring Boot)
openssl pkcs12 -export \
  -in "${OUT_DIR}/server.pem" \
  -inkey "${OUT_DIR}/server-key.pem" \
  -out "${OUT_DIR}/keystore.p12" \
  -name localssl \
  -password pass:changeit

# Clean up temporary files
rm -f "${OUT_DIR}/server.csr" "${CNF_FILE}"

echo ""
echo "✅ Certificates successfully generated in ${OUT_DIR}/"
echo ""
echo "Generated Files:"
echo "  ├── server.pem          (Server certificate)"
echo "  ├── server-key.pem      (Private key)"
echo "  ├── fullchain.pem       (Server cert + Root CA)"
echo "  └── keystore.p12        (Java / Spring Boot PKCS12 keystore, password: changeit)"
echo ""
echo "=================================================="
echo "📱 How to Connect from Mobile (iOS / Android):"
echo "=================================================="
echo "1. On your phone (connected to same WiFi), open:"
echo "   https://${SSLiP_DOMAIN}:<PORT>"
echo ""
echo "2. If untrusted, serve rootCA.pem once for phone download:"
echo "   python3 -m http.server 8000 --directory ${ROOT_CA_DIR}"
echo "   Download http://${LAN_IP}:8000/rootCA.pem on phone and install as Trusted Root CA."
echo "=================================================="
