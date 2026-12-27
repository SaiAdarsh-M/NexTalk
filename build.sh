#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
g++ -std=c++17 -O2 -Wall -Wextra -I./Crow/include server.cpp src/utils/Database.cpp \
  -o server -lsqlite3 -lsodium -lcrypto -lcurl -lpthread
