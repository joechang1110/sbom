#!/bin/bash
# ============================================================
#  SBOM 漏洞掃描系統 啟動腳本
# ============================================================
set -euo pipefail
cd "$(dirname "$0")"

echo "======================================================"
echo "  SBOM 漏洞掃描系統  啟動中..."
echo "======================================================"

# 建立虛擬環境（若不存在）
if [ ! -d "venv" ]; then
  echo "[*] 建立 Python 虛擬環境..."
  python3 -m venv venv
fi

source venv/bin/activate

# 安裝依賴
echo "[*] 安裝 Python 依賴..."
pip install -q --upgrade pip
pip install -q -r requirements.txt

echo "[OK] 依賴安裝完成"
echo "[*]  啟動 Web 服務  http://0.0.0.0:5050"
echo "[*]  按 Ctrl+C 停止"
echo ""

python3 run.py "$@"
