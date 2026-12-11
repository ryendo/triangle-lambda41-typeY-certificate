# arXiv manuscript

Lorenzo Cavallina, Ryoki Endo, and Xuefeng Liu, *Topological obstructions that prevent us from hearing the shape of a triangular drum by three of its tones.*

- [Preprint PDF](ver12a.pdf)
- [LaTeX manuscript](ver12a.tex)
- [Reproduction notes for Table 1](anc/REPRODUCE.txt)

The TeX source, bibliography and figure files match the `ver12a` arXiv submission bundle. The paper's figures are stored beside the main TeX file. Figure-generation scripts and their associated data are under [figs/](figs/).

Build the manuscript from this directory with pdfLaTeX. The generated bibliography is included.

```sh
pdflatex -halt-on-error -interaction=nonstopmode ver12a.tex
pdflatex -halt-on-error -interaction=nonstopmode ver12a.tex
```
