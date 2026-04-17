#!/usr/bin/env bash
# =============================================================================
# gen_certs.sh  –  3계층 PKI 인증서 생성 스크립트
#
# 생성 구조:
#   Root CA  →  Intermediate CA  →  단말기(Terminal) 인증서
#                               →  VAN 서버(Server)  인증서
#                               →  CRL (인증서 폐기 목록)
#
# 사용법:
#   chmod +x scripts/gen_certs.sh
#   ./scripts/gen_certs.sh [출력_디렉토리]   # 기본: ./certs
#
# 의존성: openssl 3.x
# =============================================================================
set -euo pipefail

CERT_DIR="${1:-$(dirname "$0")/../certs}"
mkdir -p "${CERT_DIR}"/{root_ca,inter_ca,terminal,van_server,revoked}

cd "${CERT_DIR}"

# ─── 공통 Subject 정보 ──────────────────────────────────────────────────────
COUNTRY="KR"
ORG="Payment Simulator"

echo "━━━ [1/6] Root CA 생성 (4096-bit RSA, 10년) ━━━━━━━━━━━━━━━━━━━━━━━━"

# Root CA 전용 OpenSSL 설정
cat > root_ca/openssl.cnf << 'EOF'
[req]
distinguished_name = req_distinguished_name
x509_extensions    = v3_root_ca
prompt             = no

[req_distinguished_name]
C  = KR
O  = Payment Simulator
CN = Payment Root CA

[v3_root_ca]
subjectKeyIdentifier   = hash
basicConstraints       = critical, CA:TRUE, pathlen:1
keyUsage               = critical, keyCertSign, cRLSign
EOF

openssl genrsa -out root_ca/root_ca.key 4096
openssl req -new -x509 -days 3650 \
    -key root_ca/root_ca.key \
    -out root_ca/root_ca.crt \
    -config root_ca/openssl.cnf

echo "✔ Root CA: ${CERT_DIR}/root_ca/root_ca.crt"

echo ""
echo "━━━ [2/6] Intermediate CA 생성 (2048-bit RSA, 5년) ━━━━━━━━━━━━━━━━━"

cat > inter_ca/openssl.cnf << 'EOF'
[req]
distinguished_name = req_distinguished_name
prompt             = no

[req_distinguished_name]
C  = KR
O  = Payment Simulator
CN = Payment Intermediate CA

[v3_inter_ca]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always, issuer
basicConstraints       = critical, CA:TRUE, pathlen:0
keyUsage               = critical, keyCertSign, cRLSign

[crl_ext]
authorityKeyIdentifier = keyid:always
EOF

openssl genrsa -out inter_ca/inter_ca.key 2048
openssl req -new \
    -key inter_ca/inter_ca.key \
    -out inter_ca/inter_ca.csr \
    -config inter_ca/openssl.cnf

openssl x509 -req -days 1825 \
    -in inter_ca/inter_ca.csr \
    -CA root_ca/root_ca.crt -CAkey root_ca/root_ca.key -CAcreateserial \
    -out inter_ca/inter_ca.crt \
    -extfile inter_ca/openssl.cnf -extensions v3_inter_ca

echo "✔ Intermediate CA: ${CERT_DIR}/inter_ca/inter_ca.crt"

echo ""
echo "━━━ [3/6] 단말기 인증서 생성 (Terminal-001) ━━━━━━━━━━━━━━━━━━━━━━━━"

cat > terminal/openssl.cnf << 'EOF'
[req]
distinguished_name = req_distinguished_name
prompt             = no

[req_distinguished_name]
C  = KR
O  = Payment Simulator
CN = Terminal-001

[v3_terminal]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always, issuer
basicConstraints       = critical, CA:FALSE
keyUsage               = critical, digitalSignature
extendedKeyUsage       = clientAuth
EOF

openssl genrsa -out terminal/terminal.key 2048
openssl req -new \
    -key terminal/terminal.key \
    -out terminal/terminal.csr \
    -config terminal/openssl.cnf

openssl x509 -req -days 365 \
    -in terminal/terminal.csr \
    -CA inter_ca/inter_ca.crt -CAkey inter_ca/inter_ca.key -CAcreateserial \
    -out terminal/terminal.crt \
    -extfile terminal/openssl.cnf -extensions v3_terminal

# 인증서 체인 생성 (단말기 → Intermediate → Root)
cat terminal/terminal.crt inter_ca/inter_ca.crt > terminal/terminal_chain.pem
echo "✔ 단말기 인증서: ${CERT_DIR}/terminal/terminal.crt"

echo ""
echo "━━━ [4/6] VAN 서버 인증서 생성 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

cat > van_server/openssl.cnf << 'EOF'
[req]
distinguished_name = req_distinguished_name
prompt             = no

[req_distinguished_name]
C  = KR
O  = Payment Simulator
CN = VAN Server

[v3_server]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always, issuer
basicConstraints       = critical, CA:FALSE
keyUsage               = critical, digitalSignature, keyEncipherment
extendedKeyUsage       = serverAuth
subjectAltName         = DNS:localhost, IP:127.0.0.1
EOF

openssl genrsa -out van_server/van_server.key 2048
openssl req -new \
    -key van_server/van_server.key \
    -out van_server/van_server.csr \
    -config van_server/openssl.cnf

openssl x509 -req -days 365 \
    -in van_server/van_server.csr \
    -CA inter_ca/inter_ca.crt -CAkey inter_ca/inter_ca.key -CAcreateserial \
    -out van_server/van_server.crt \
    -extfile van_server/openssl.cnf -extensions v3_server

cat van_server/van_server.crt inter_ca/inter_ca.crt > van_server/van_server_chain.pem
echo "✔ VAN 서버 인증서: ${CERT_DIR}/van_server/van_server.crt"

echo ""
echo "━━━ [5/6] 취소(Revoked) 테스트용 단말기 인증서 생성 ━━━━━━━━━━━━━━━━"

cat > revoked/openssl.cnf << 'EOF'
[req]
distinguished_name = req_distinguished_name
prompt             = no

[req_distinguished_name]
C  = KR
O  = Payment Simulator
CN = Terminal-REVOKED

[v3_revoked]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always, issuer
basicConstraints       = critical, CA:FALSE
keyUsage               = critical, digitalSignature
extendedKeyUsage       = clientAuth
EOF

openssl genrsa -out revoked/revoked.key 2048
openssl req -new \
    -key revoked/revoked.key \
    -out revoked/revoked.csr \
    -config revoked/openssl.cnf

openssl x509 -req -days 365 -set_serial 999 \
    -in revoked/revoked.csr \
    -CA inter_ca/inter_ca.crt -CAkey inter_ca/inter_ca.key \
    -out revoked/revoked.crt \
    -extfile revoked/openssl.cnf -extensions v3_revoked

cat revoked/revoked.crt inter_ca/inter_ca.crt > revoked/revoked_chain.pem
echo "✔ 취소용 인증서: ${CERT_DIR}/revoked/revoked.crt (serial=999)"

echo ""
echo "━━━ [6/6] CRL 생성 (Intermediate CA 서명) ━━━━━━━━━━━━━━━━━━━━━━━━━"

# openssl ca 명령어용 데이터베이스 초기화
mkdir -p inter_ca/db
touch inter_ca/db/index.txt
echo "01" > inter_ca/db/serial.txt
echo "01" > inter_ca/db/crlnumber.txt

cat >> inter_ca/openssl.cnf << 'EOF'

[ca]
default_ca = CA_default

[CA_default]
dir              = ./inter_ca
database         = $dir/db/index.txt
serial           = $dir/db/serial.txt
crlnumber        = $dir/db/crlnumber.txt
certificate      = $dir/inter_ca.crt
private_key      = $dir/inter_ca.key
default_md       = sha256
default_crl_days = 30
default_days     = 365
unique_subject   = no

[crl_ext]
authorityKeyIdentifier = keyid:always
EOF

# 빈 CRL (정상 운영용)
openssl ca -gencrl \
    -keyfile inter_ca/inter_ca.key \
    -cert inter_ca/inter_ca.crt \
    -out inter_ca/inter_ca_empty.crl \
    -config inter_ca/openssl.cnf 2>/dev/null
echo "✔ 빈 CRL: ${CERT_DIR}/inter_ca/inter_ca_empty.crl"

# Serial 999 폐기 (revoked cert)
echo "V	991231235959Z		999	unknown	/CN=Terminal-REVOKED" >> inter_ca/db/index.txt
openssl ca -gencrl \
    -keyfile inter_ca/inter_ca.key \
    -cert inter_ca/inter_ca.crt \
    -out inter_ca/inter_ca_revoked.crl \
    -config inter_ca/openssl.cnf 2>/dev/null || true

# 더 간단한 방법으로 revoked CRL 생성
openssl ca -revoke revoked/revoked.crt \
    -keyfile inter_ca/inter_ca.key \
    -cert inter_ca/inter_ca.crt \
    -config inter_ca/openssl.cnf 2>/dev/null || true
openssl ca -gencrl \
    -keyfile inter_ca/inter_ca.key \
    -cert inter_ca/inter_ca.crt \
    -out inter_ca/inter_ca_with_revoked.crl \
    -config inter_ca/openssl.cnf 2>/dev/null

echo "✔ Revoked CRL: ${CERT_DIR}/inter_ca/inter_ca_with_revoked.crl"

# CA 번들 생성 (Intermediate + Root, 검증용)
cat inter_ca/inter_ca.crt root_ca/root_ca.crt > ca_bundle.pem

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "✔ 인증서 생성 완료: ${CERT_DIR}"
echo ""
echo "  검증 명령어:"
echo "  openssl verify -CAfile ${CERT_DIR}/ca_bundle.pem ${CERT_DIR}/terminal/terminal.crt"
echo "  openssl verify -CAfile ${CERT_DIR}/ca_bundle.pem ${CERT_DIR}/van_server/van_server.crt"
echo "  openssl crl -in ${CERT_DIR}/inter_ca/inter_ca_empty.crl -text -noout"
