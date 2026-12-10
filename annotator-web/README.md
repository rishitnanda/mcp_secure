# Hosted annotation instrument

A Vercel deployment of the scope-label annotation task. Send an annotator the
root URL; collect their answers at `/admin` with a password.

```
annotator-web/
  build.py             generates the page from the sheet and the codebook
  public/index.html    the annotation page (generated -- do not edit)
  public/admin.html    password-gated results view
  api/submit.js        stores one submission
  api/results.js       returns all submissions, password required
  package.json         one dependency: @vercel/blob
  vercel.json          security headers
```

The annotation page is generated, never edited by hand:

```bash
python annotator-web/build.py
```

It pulls the 50 cases from `benchmark/results/annotation_sheet_blind.csv` and
the decision criteria from `benchmark/ANNOTATION_CODEBOOK.md`, which are
rendered into the page itself: the annotator needs the URL and nothing else.
Run it again whenever either source changes.

The codebook's Procedure, After scoring and Reference sections are left out,
because they describe the CSV-and-repository workflow rather than what the
annotator does here; the site supplies its own closing section instead. The
criteria above those headings are used verbatim, so the codebook remains the
single source of truth for the substance.

---

## Setting it up

### 1. Install the CLI and log in

```bash
npm i -g vercel
```

```bash
vercel login
```

### 2. Deploy once, to create the project

From `annotator-web/`:

```bash
cd annotator-web && vercel
```

Accept the defaults. It will ask to link a project — create a new one. The
first deploy is a preview; the site will not work properly yet, because it has
no storage and no password. That is expected.

### 3. Add a Blob store

In the Vercel dashboard, open the project, go to the **Storage** tab, and
create a **Blob** store, connecting it to this project. That injects
`BLOB_READ_WRITE_TOKEN` automatically — you do not set it by hand.

If your dashboard offers Blob only through the marketplace, or names it
differently, the only requirement is that `BLOB_READ_WRITE_TOKEN` ends up in
the project's environment variables. Nothing else in the code touches storage.

### 4. Set the admin password

```bash
vercel env add ADMIN_PASSWORD production
```

Type the password when prompted. Do it once more for `preview` if you want the
admin page to work on preview deployments too. `api/results.js` refuses every
request when this is unset, so the panel is locked rather than open by default.

### 5. Deploy for real

```bash
vercel --prod
```

Vercel prints the production URL.

### 6. Check it before sending it to anyone

Open the root URL, label one case, put a name in, submit. Then open `/admin`,
enter the password, and confirm the submission is listed. Delete that test
submission from the Blob store in the dashboard before the real run.

---

## Using it

**Send the annotator** the root URL. That is all they need: the criteria open
automatically on their first visit and stay reachable from the side panel.

Do not send them `benchmark/results/second_annotator_sample_key.json`, and do
not send them the anonymized artifact bundle either &mdash; the key is in it,
correctly, for reviewers.

They work through 50 cases, one at a time. Progress is kept in their browser,
so they can stop and resume. At the end they put their name in and press
Submit. The CSV download still works if the submit ever fails.

**Collect the results** at `<your-url>/admin`. Each submission has a Download
CSV button; the table below compares every annotator case by case. Then:

```bash
python -m benchmark.annotation_agreement score --sheet annotation_<name>.csv
```

That writes Cohen's kappa with a bootstrap interval, the confusion matrix, and
every disagreement in full for adjudication.

---

## What this is and is not

The annotation page is **public**: anyone with the link can submit. That is
deliberate, so the annotator has no account to create and no password to lose.
The URL is unlisted, a submission can only add a record and never read one, and
the payload is labels on public benchmark traces. If you would rather gate it,
add a shared code to `api/submit.js` and put it in the same message as the link.

The admin password is a **single shared secret** compared server-side in
constant time, with a short delay on failure. That is proportionate for reading
50 annotation labels. It is not an authentication system, and the password
should not be one you use anywhere else.

The page carries no labels, no property values and no reference to the answer
key. An annotator who has seen the first annotator's answers is not
independent, and the agreement number is then worth nothing.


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

## If `/admin` does not load

The page tells you which problem you have. Read what it says before changing
anything.

**404, or Vercel's "not found" page.** The file is `admin.html`, and Vercel does
not strip `.html` from URLs unless asked. `vercel.json` sets `"cleanUrls": true`
to fix this; if you deployed before that was added, redeploy:

```bash
cd annotator-web && vercel --prod
```

To confirm that is the cause, open `<your-url>/admin.html` — if that works and
`/admin` does not, it is this and nothing else.

**The page loads but says "ADMIN_PASSWORD is not set on this deployment".**
The variable is missing from the environment you are actually visiting.
Production and preview are separate; setting it for one does not set it for the
other, and a variable added after the last deploy is not picked up until you
deploy again.

```bash
vercel env add ADMIN_PASSWORD production
```

```bash
vercel --prod
```

**"wrong password" when the password is right.** Same cause, opposite symptom:
you are on a deployment carrying a different value. Check which environment the
URL belongs to — preview URLs have a deployment hash in them, production does
not.

**"could not read submissions".** The Blob store is not connected to this
project, so `BLOB_READ_WRITE_TOKEN` is absent. Connect it in the dashboard under
Storage, then redeploy. Submitting will be failing too, for the same reason.

**Nothing at all, blank page.** Open the browser console. This is a static page
with no build step, so the only realistic cause is that `admin.html` did not
deploy — check it is in `annotator-web/public/`.
