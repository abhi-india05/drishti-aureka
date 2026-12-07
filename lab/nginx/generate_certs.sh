#!/usr/bin/env bash
set -euo pipefail
mkdir -p "$(dirname "$0")/certs"
openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout "$(dirname "$0")/certs/prod.key" \
  -out "$(dirname "$0")/certs/prod.crt" \
  -subj "/C=IN/O=Demo Bank Ltd/CN=www.demobank.test" \
  -addext "subjectAltName=DNS:www.demobank.test,DNS:netbanking.demobank.test,DNS:kyc-partner.demobank.test"
openssl req -x509 -nodes -days 14 -newkey rsa:2048 \
  -keyout "$(dirname "$0")/certs/nonprod.key" \
  -out "$(dirname "$0")/certs/nonprod.crt" \
  -subj "/C=IN/O=Demo Bank NonProd/CN=uat.demobank.test" \
  -addext "subjectAltName=DNS:uat.demobank.test,DNS:dev.demobank.test,DNS:qa.demobank.test"
echo "Certificates generated."
