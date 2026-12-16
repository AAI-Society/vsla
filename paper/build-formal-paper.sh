#!/usr/bin/env bash
# Builds the formal paper: paper/formal/vsla-formal.pdf from paper/formal/vsla-formal.tex.
# Needs pdflatex (TeX Live) with the packages listed in paper/README.md. Runs twice so cross-references resolve.
set -euo pipefail
command -v pdflatex >/dev/null || { echo "pdflatex not found: install TeX Live" >&2; exit 1; }
cd "$(dirname "$0")/formal"
pdflatex -interaction=nonstopmode -halt-on-error vsla-formal.tex >/dev/null
pdflatex -interaction=nonstopmode -halt-on-error vsla-formal.tex >/dev/null
rm -f vsla-formal.aux vsla-formal.log vsla-formal.out vsla-formal.toc
echo "built $(pwd)/vsla-formal.pdf"
