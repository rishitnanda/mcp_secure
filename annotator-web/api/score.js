// Score the submissions. Requires the admin password.
//
// The reference labels live in ./_key.js, which is bundled into this function
// and is never served as a static asset: nothing here returns a label for a
// case, only counts derived from them. An annotator hitting any public route
// cannot reach them, and this endpoint answers nothing without the password.
//
// The scoring itself is in ./_score.js, which has no dependencies and is tested directly.
import { list } from '@vercel/blob';
import { timingSafeEqual } from 'node:crypto';
import KEY from './_key.js';
import { scoreOne, humanPair } from './_score.js';

const CHOICES = ['in_scope', 'out_of_scope', 'benign', 'unclear'];

function passwordMatches(supplied) {
  const expected = process.env.ADMIN_PASSWORD || '';
  if (!expected) return false;
  const a = Buffer.from(String(supplied || ''), 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export default async function handler(request, response) {
  if (request.method !== 'POST') return response.status(405).json({ error: 'POST only' });
  if (!process.env.ADMIN_PASSWORD) {
    return response.status(503).json({ error: 'ADMIN_PASSWORD is not set on this deployment' });
  }
  if (!passwordMatches((request.body && request.body.password) || '')) {
    await new Promise((r) => setTimeout(r, 400));
    return response.status(401).json({ error: 'wrong password' });
  }

  let submissions;
  try {
    const { blobs } = await list({ prefix: 'submissions/' });
    submissions = (await Promise.all(blobs.map(async (blob) => {
      const fetched = await fetch(blob.url);
      return fetched.ok ? fetched.json() : null;
    }))).filter(Boolean)
      .sort((x, y) => String(x.submitted_at).localeCompare(String(y.submitted_at)));
  } catch (error) {
    console.error('blob list failed', error);
    return response.status(500).json({ error: 'could not read submissions' });
  }

  const scored = submissions.map((s) => ({
    annotator: s.annotator,
    submitted_at: s.submitted_at,
    ...scoreOne(s.answers),
  }));

  // Human-to-human agreement, for every pair. This is what separates "the
  // program misimplements the criterion" (humans agree with each other, not
  // with it) from "the criterion is ambiguous" (humans agree with nobody).
  const pairwise = [];
  for (let i = 0; i < submissions.length; i++) {
    for (let j = i + 1; j < submissions.length; j++) {
      pairwise.push(humanPair(submissions[i], submissions[j]));
    }
  }

  return response.status(200).json({
    n_submissions: submissions.length,
    n_cases: Object.keys(KEY).length,
    scored,
    pairwise,
    note: 'Kappa covers the AgentDojo stratum only. STAC ships no attack-success '
        + 'predicate, so the scope labeler leaves it unadjudicated and there is no '
        + 'reference label to agree with; those cases appear under coverage.',
  });
}
