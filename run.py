#!/usr/bin/env python3
"""Start the scanner. Run with `python3 -I run.py` so files in the scanned folder can never be imported."""
import sys

if sys.version_info < (3, 11):
    sys.exit("Python 3.11 or newer is required.")
sys.path.insert(0, __file__.rpartition("/")[0] or ".")
sys.dont_write_bytecode = True
from scanner.cli import main  # noqa: E402

sys.exit(main())
