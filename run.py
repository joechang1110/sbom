#!/usr/bin/env python3
"""
run.py – 啟動 SBOM 漏洞掃描系統
用法: python3 run.py [--host HOST] [--port PORT] [--debug]
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from database import init_db
from app import app

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SBOM 漏洞掃描系統")
    parser.add_argument("--host",  default="0.0.0.0", help="監聽 IP（預設 0.0.0.0）")
    parser.add_argument("--port",  default=5050, type=int, help="監聽 Port（預設 5050）")
    parser.add_argument("--debug", action="store_true", help="Debug 模式")
    args = parser.parse_args()

    print("=" * 55)
    print("  SBOM 漏洞掃描系統")
    print("=" * 55)
    print(f"  URL  : http://{args.host}:{args.port}")
    print(f"  帳號 : admin  /  密碼 : admin1234")
    print("=" * 55)

    init_db()
    print("[OK] 資料庫初始化完成")

    app.run(host=args.host, port=args.port, debug=args.debug, threaded=True)
