#!/bin/bash
# BugHunter Setup Script
set -e

echo "=== BugHunter Setup ==="

# Check Python
python3 --version || { echo "Python3 not found"; exit 1; }

# Install dependencies
pip3 install --break-system-packages -r requirements.txt 2>/dev/null || pip3 install -r requirements.txt 2>/dev/null || echo "Dependencies already installed or use venv"

# Create config directory
mkdir -p ~/.config/bughunter
mkdir -p ~/BugHunter/results

# Copy .env if not exists
if [ ! -f .env ] && [ -f .env.example ]; then
    cp .env.example .env
    echo "Created .env from .env.example - edit with your API key"
fi

# Check security tools
echo ""
echo "Checking security tools..."
for tool in nmap nuclei httpx subfinder; do
    if command -v $tool &>/dev/null; then
        echo "  [OK] $tool"
    else
        echo "  [MISSING] $tool - install separately"
    fi
done

echo ""
echo "Setup complete!"
echo "Run: python3 bughunter.py"
