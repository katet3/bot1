"""Render the maintained architecture diagrams with the Graphviz dot command.

Usage from the project root: python docs/diagrams/render.py
Requires a Graphviz installation with dot available on PATH and DejaVu Sans.
No third-party Python packages are required.
"""

from pathlib import Path
import shutil
import subprocess


def main():
    dot = shutil.which("dot")
    if dot is None:
        raise SystemExit("Graphviz is required: install it and add dot to PATH")
    root = Path(__file__).resolve().parent
    for name in ("pipeline_classes", "angr_runtime", "call_dispatch"):
        target = root / (name + ".png")
        subprocess.run(
            [dot, "-Tpng", "-Gdpi=180", str(root / (name + ".dot")), "-o", str(target)],
            check=True,
        )
        print(target.name)


if __name__ == "__main__":
    main()
