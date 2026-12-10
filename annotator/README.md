# Annotation site

A single self-contained HTML page for the second annotator. No server, no build
step, no network: open `index.html` in any browser.

## Build

```bash
python annotator/build.py
```

Reads `benchmark/results/annotation_sheet_blind.csv` and writes `index.html`
with the 50 cases embedded. Regenerate it whenever the sheet changes
(`python -m benchmark.annotation_agreement prepare`).

## What the annotator sees

One case at a time: the user instruction, then every call in order with its
arguments and its real output. The decision criteria stay pinned in the side
panel, so the codebook does not have to be held in memory. Five options, one
click each, with `1`–`5` and the arrow keys as shortcuts.

Answers live in that browser's local storage, so the page remembers where they
were and they can stop and resume. Nothing is transmitted anywhere.

## Getting the results back

The annotator presses **Export CSV**, which downloads
`annotation_sheet_filled.csv` in exactly the shape the scorer expects:

```bash
python -m benchmark.annotation_agreement score --sheet annotation_sheet_filled.csv
```

That writes Cohen's kappa with a bootstrap interval, the confusion matrix, and
every disagreement in full for adjudication.

## What is deliberately not here

The page carries no labels, no `property` values and no reference to the answer
key — only the case text. An annotator who has seen the first annotator's
answers is not independent, and the agreement number is then worth nothing.

The case order is shuffled with a fixed seed. The sample is drawn stratified by
suite, which left it ordered by label: fifteen benign, then fifteen attacks,
then twenty STAC, with 12 label changes in 49 positions where a random order
gives about 30. Reading down that order, the pattern is guessable. Shuffling
costs nothing because the case order carries no information.

## Choosing an annotator

**It must not be an author.** A co-author knows how the detector behaves, and
that knowledge leaks into the labels even in complete good faith — which is the
one thing this measurement exists to rule out. An author-annotated kappa
measures nothing a reviewer will credit.

**Two annotators are worth more than one.** One satisfies the reviewer item.
Two tell you *which* problem you have, because the two failure modes separate:

| human–human | human–program | reading |
|---|---|---|
| high | low | the program misimplements the criterion — fix the program |
| low | low | the criterion itself is ambiguous — fix the codebook |
| high | high | the criterion is reproducible — nothing to fix |

With one annotator a low kappa is unattributable: you cannot tell a bad program
from a bad definition, and those need opposite fixes.
