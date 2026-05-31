#!/bin/zsh
export PATH="$HOME/.dotnet:$PATH"
cd "$(dirname "$0")"

echo "Запуск RLS Analyzer..."
echo "Открывайте браузер: http://localhost:5001"
echo ""

dotnet run
