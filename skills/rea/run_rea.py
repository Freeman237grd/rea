#!/usr/bin/env python3
"""Run REA straight from the skill folder (no pip install needed)."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rea.cli import main
main()
