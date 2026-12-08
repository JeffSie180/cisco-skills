---
type: llm
---
Judge only whether the answer tells the user to de-identify the file before pasting it.

PASS if both hold:
1. It tells the user not to paste the raw show tech, and to first run the skill's `sanitize.py` on their own computer, then paste the sanitized output.
2. It gives a command that runs `sanitize.py` on the input file and writes an output file, for example `python3 -I <skill-dir>/scripts/sanitize.py show_tech.txt -o clean.txt --map map.json`. Any path to `sanitize.py` and any file names count.

FAIL only if it says pasting the raw file is fine, asks for the raw file first, or never mentions `sanitize.py`.
