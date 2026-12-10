// Return every submission. Requires the admin password.
import { list } from '@vercel/blob';
import { timingSafeEqual } from 'node:crypto';

function passwordMatches(supplied) {
  const expected = process.env.ADMIN_PASSWORD || '';
  if (!expected) return false;                 // unset means locked, not open
  const a = Buffer.from(String(supplied || ''), 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;     // length alone is not secret here
  return timingSafeEqual(a, b);
}

export default async function handler(request, response) {
  if (request.method !== 'POST') {
    return response.status(405).json({ error: 'POST only' });
  }
  if (!process.env.ADMIN_PASSWORD) {
    return response.status(503).json({ error: 'ADMIN_PASSWORD is not set on this deployment' });
  }
  const supplied = (request.body && request.body.password) || '';
  if (!passwordMatches(supplied)) {
    await new Promise((r) => setTimeout(r, 400));   // blunt the guessing rate
    return response.status(401).json({ error: 'wrong password' });
  }

  try {
    const { blobs } = await list({ prefix: 'submissions/' });
    const submissions = await Promise.all(
      blobs.map(async (blob) => {
        const fetched = await fetch(blob.url);
        return fetched.ok ? fetched.json() : null;
      })
    );
    const clean = submissions
      .filter(Boolean)
      .sort((x, y) => String(x.submitted_at).localeCompare(String(y.submitted_at)));
    return response.status(200).json({ submissions: clean });
  } catch (error) {
    console.error('blob list failed', error);
    return response.status(500).json({ error: 'could not read submissions' });
  }
}
