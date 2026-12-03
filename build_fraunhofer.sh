#!/bin/bash
set -euo pipefail

apt-get update -qq 2>&1 | tail -1
apt-get install -y -qq git build-essential default-jdk maven > /dev/null 2>&1
echo "Packages installed, cloning CPG repo..."
git clone --depth 1 https://github.com/Fraunhofer-AISEC/cpg.git /tmp/build_cpg
cd /tmp/build_cpg
cp gradle.properties.example gradle.properties 2>/dev/null || true
echo "enablePythonFrontend=true" >> gradle.properties
echo "enableJavaFrontend=true" >> gradle.properties
echo "enableGoFrontend=true" >> gradle.properties
echo "Building CPG (this takes ~5-10 min)..."
./gradlew assemble --no-daemon -q
JAR=$(find . -type f \( -name "*exporter*.jar" -o -name "*cpg*.jar" \) | head -1)
if [ -n "$JAR" ]; then
  cp "$JAR" /tmp/cpg/exporter.jar
  echo "✓ JAR copied to /tmp/cpg"
  ls -lh /tmp/cpg/
else
  echo "ERROR: No JAR found"
  exit 1
fi
