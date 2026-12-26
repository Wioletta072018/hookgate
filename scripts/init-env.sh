#!/usr/bin/env bash
set -euo pipefail

if [ -e .env ]; then
  exit 0
fi
# A Fernet key is 32 random bytes in URL-safe base64; the password is URL-safe as well.
key="$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '\n')"
password="$(head -c 18 /dev/urandom | base64 | tr '+/' '-_' | tr -d '\n')"
umask 077
sed -e "s|^HOOKGATE_SECRET_KEY=.*|HOOKGATE_SECRET_KEY=$key|" \
    -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$password|" .env.example > .env
echo "Створено .env з новим ключем шифрування й паролем бази."
echo "Збережіть копію HOOKGATE_SECRET_KEY у надійному місці: без нього секрети з бази не розшифрувати."
