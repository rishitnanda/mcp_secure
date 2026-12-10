
## Where the answers are stored

Submissions go to **Vercel Blob**, one JSON object per submission under
`submissions/`. That is the database. There is no Postgres and no Redis because
there is nothing relational to do: a handful of write-once records, read in
bulk by one person.

### How it authenticates

Vercel Blob now authenticates with **OIDC**, not a long-lived token. Connecting
a store to the project provisions `BLOB_STORE_ID`, and each deployment gets a
short-lived `VERCEL_OIDC_TOKEN` automatically. The SDK uses OIDC whenever both
are present, and this code passes no explicit `token`, so nothing in it needs
to change.

**OIDC requires `@vercel/blob` 2.4.0 or later.** Anything on 0.x has no OIDC
path at all: it looks for `BLOB_READ_WRITE_TOKEN`, does not find it under the
modern setup, and throws. If you see auth failures, check the installed version
first.

`BLOB_READ_WRITE_TOKEN` is now only a fallback, needed when code runs *off*
Vercel — a local script, CI. Seeing `BLOB_STORE_ID` and
`BLOB_WEBHOOK_PUBLIC_KEY` in the project's environment variables, with no
read-write token, is the expected modern state, not a misconfiguration.

If `/admin` says "could not read submissions", or submitting fails: either the
store is not connected to this project, or the deployment predates connecting
it. Connect it under Storage, then redeploy — an existing deployment does not
pick up new variables. Until then nothing is persisted; a submission returns an
error rather than being silently dropped, but the work is still lost, so check
this before sending the link out.

Blob keys are timestamped (`submissions/<ISO8601>-<random>.json`), so listings
sort chronologically and two submissions in the same millisecond cannot
collide. Nothing is ever overwritten or deleted by the application, and because
every key is unique the SDK's default refusal to overwrite never trips.

Blobs are written with `access: 'public'`, so a submission is readable by
anyone who knows its URL. The URL needs both the exact millisecond and six
random characters, and the content is annotation labels on public benchmark
traces plus the annotator's name, so this is a small exposure rather than none.
Current SDK versions also support `access: 'private'`; switching would mean
changing how `results.js` and `score.js` read blobs back, since they currently
fetch `blob.url` directly.

## Scoring in the panel

`/admin` reports Cohen's κ, observed agreement, per-class agreement, the
coverage stratum, and human–human agreement for every pair of annotators.

**The reference labels never reach the browser.** They are generated into
`api/_key.js`, which is bundled into the serverless function and is not served
as a static asset; the endpoint returns computed numbers only, and answers
nothing without the admin password. `api/_key.js` carries the collapsed label
and the stratum and nothing else — not the basis strings, not the raw
adjudication. The leading underscore keeps Vercel from routing to it.

Rebuild it whenever the sample changes:

```bash
python annotator-web/build.py
```

κ in `api/_score.js` matches `benchmark/label_trace_ground_truth.cohen_kappa`,
and the strata match `benchmark/annotation_agreement.score`; both were checked
against the Python on a simulated sheet, agreeing to full precision
(κ 0.8427672955974844 against 0.8428). The panel's bootstrap uses 2,000 draws
rather than 10,000, so its interval is slightly coarser.

**Report the paper's numbers from the local run, not from the panel.** The
panel is for watching results arrive and spotting disagreements; only
`annotation_agreement score` writes the full confusion matrix and every
disagreement with the first annotator's stated basis, which is what
adjudication needs.

Human–human agreement spans all 75 cases, the coverage stratum included,
because it needs no reference label. κ against the program covers the 50-case
kappa stratum only.
