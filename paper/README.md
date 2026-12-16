# Papers

| File | What it is |
|---|---|
| [`vsla.tex`](vsla.tex), [`vsla.pdf`](vsla.pdf) | The design paper: *VSLA: Supply-chain Levels for Machine-to-Machine Vulnerability Disclosure*. Appendix O restates the formal statements. |
| [`img/`](img) | The figures the design paper includes. |
| [`formal/`](formal) | The formal treatment (`vsla-formal.tex`, `vsla-formal.pdf`). |

## Build

```bash
./paper/build-design-paper.sh     # builds paper/vsla.pdf from paper/vsla.tex
./paper/build-formal-paper.sh     # builds paper/formal/vsla-formal.pdf from paper/formal/vsla-formal.tex
```

Each script runs `pdflatex` twice and removes the build artefacts.

The scripts need `pdflatex` from a TeX Live installation. The design paper also needs the packages `sourceserifpro`, `sourcesanspro`, `sourcecodepro`, `microtype`, `tikz`, `booktabs`, `longtable` and `hyperref`. Build artefacts (`*.aux`, `*.log`, `*.out`, `*.toc`) are ignored by git.

## Licence

The papers and figures are licensed under CC BY 4.0 (see [LICENSE-SPEC](../LICENSE-SPEC)).

## Comments

Comment on the text in the [Google Doc](https://docs.google.com/document/d/1rXMhJPS1SQtazgR_-1UMWoz8-KeJDoyQ/edit?usp=sharing&rtpof=true&sd=true). Open an issue or a pull request for the specification, schema or verifier. Comments are folded into `vsla.tex` with each revision.
