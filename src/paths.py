from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[1]
EXAMPLES_DIR = PROJECT_DIR / "examples"
COMPILED_DIR = EXAMPLES_DIR / "compiled"
OUTPUT_DIR = PROJECT_DIR / "outputs"
DEFAULT_CAP = COMPILED_DIR / "name1" / "name1.cap"
DEFAULT_SYMBOLS = EXAMPLES_DIR / "symbolic_execution" / "name1" / "symbols.json"
