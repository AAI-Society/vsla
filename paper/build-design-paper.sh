#!/usr/bin/env bash
# Builds the design paper: paper/vsla.pdf from paper/vsla.tex.
# Needs pdflatex (TeX Live) with the packages listed in paper/README.md. Runs twice so cross-references resolve.
set -euo pipefail
command -v pdflatex >/dev/null || { echo "pdflatex not found: install TeX Live" >&2; exit 1; }
cd "$(dirname "$0")"
pdflatex -interaction=nonstopmode -halt-on-error vsla.tex >/dev/null
pdflatex -interaction=nonstopmode -halt-on-error vsla.tex >/dev/null
rm -f vsla.aux vsla.log vsla.out vsla.toc
echo "built $(pwd)/vsla.pdf"
