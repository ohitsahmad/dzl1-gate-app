#!/bin/sh
# Compile+run the pure-JVM gate logic test. Needs only a JDK 17+ (javac/java).
# Usage: sh tools/compile_test.sh
set -eu
cd "$(dirname "$0")/.."
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT INT TERM
javac -d "$OUT" \
  app/src/main/java/com/ahmad/dzl1gate/GateLogic.java \
  tools/verify/GateLogicTest.java
java -cp "$OUT" com.ahmad.dzl1gate.GateLogicTest
