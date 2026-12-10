// Store one annotator's completed sheet.
//
// Public on purpose: the annotator gets a plain link, with no account to make
// and no password to lose. The URL is unlisted, the payload is benchmark trace
// labels rather than anything sensitive, and a submission can only add a blob,
// never read or overwrite one. Reading them back requires the admin password.
import { put } from '@vercel/blob';

const MAX_BYTES = 256 * 1024;   // a full sheet is a few KB; this is slack, not a target

export default async function handler(request, response) {
  if (request.method !== 'POST') {
    return response.status(405).json({ error: 'POST only' });
  }

  const body = request.body && typeof request.body === 'object' ? request.body : {};
  const name = String(body.annotator || '').trim().slice(0, 80);
  const answers = body.answers;

  if (!name) return response.status(400).json({ error: 'annotator name is required' });
  if (!answers || typeof answers !== 'object') {
    return response.status(400).json({ error: 'answers must be an object' });
  }

  const record = {
    annotator: name,
    submitted_at: new Date().toISOString(),
    answers,
  };
  const serialized = JSON.stringify(record);
  if (serialized.length > MAX_BYTES) {
    return response.status(413).json({ error: 'submission too large' });
  }

  // Timestamp first so listings sort chronologically; random suffix so two
  // submissions in the same millisecond cannot collide.
  const key = `submissions/${record.submitted_at}-${Math.random().toString(36).slice(2, 8)}.json`;

  try {
    await put(key, serialized, {
      access: 'public',          // unguessable URL; the index is what we gate
      contentType: 'application/json',
      addRandomSuffix: false,
    });
  } catch (error) {
    console.error('blob put failed', error);
    return response.status(500).json({ error: 'could not store the submission' });
  }

  const labelled = Object.values(answers).filter((a) => a && a.value).length;
  return response.status(200).json({ ok: true, labelled });
}
