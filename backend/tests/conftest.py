import os
import sys
from pathlib import Path

os.environ.setdefault("AGENTSEC_DATABASE_PATH", "test-agentsec.db")
os.environ.setdefault("AGENTSEC_SECRET_KEY", "test-secret-key-with-at-least-32-bytes")
os.environ.setdefault("AGENTSEC_BOOTSTRAP_PASSWORD", "correct-horse-battery-staple")

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
