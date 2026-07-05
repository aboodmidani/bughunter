#!/usr/bin/env python3
"""
BugHunter - Entry Point
Run: python3 bughunter.py
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cli import main

if __name__ == "__main__":
    main()
