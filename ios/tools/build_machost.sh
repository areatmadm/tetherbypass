#!/bin/sh
# Builds the macOS command-line host of the SOCKS5 core into ios/build/machost.
set -e
cd "$(dirname "$0")/.."
mkdir -p build
xcrun swiftc -swift-version 5 -O -o build/machost TetherBypass/Core/*.swift tools/machost/main.swift
echo "built: $(pwd)/build/machost"
