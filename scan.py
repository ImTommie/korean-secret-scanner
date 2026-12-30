"""CLI 실행:  python scan.py <대상폴더> -o report.html"""
import sys
from secret_scanner.cli import main

if __name__ == "__main__":
    sys.exit(main())
