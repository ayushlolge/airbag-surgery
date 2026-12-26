export const COMMON_ENVELOPES = ['data', 'payload', 'result', 'body', 'response'] as const;

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === 'object' && !Array.isArray(val);
}

function jaccardSimilarity(a: string[], b: string[]): number {
  if (a.length === 0 || b.length === 0) return 0;
  const setA = new Set(a);
  const setB = new Set(b);
  let intersection = 0;
  for (const k of setA) {
    if (setB.has(k)) intersection++;
  }
  const union = new Set([...setA, ...setB]).size;
  return union === 0 ? 0 : intersection / union;
}

export function detectEnvelopeUnwrap(
  payload: Record<string, unknown>,
  baselineKeys: string[],
  jaccardThreshold = 0.65
): { envelopeKey: string | null; envelopePath: string[]; unwrapped: Record<string, unknown>; jaccard: number } {
  let current: Record<string, unknown> = payload;
  let firstEnvelopeKey: string | null = null;
  const envelopePath: string[] = [];
  let bestJaccard = 0;

  // Iterative single-key peel up to depth 3
  for (let depth = 0; depth < 3; depth++) {
    const keys = Object.keys(current);
    if (keys.length === 1) {
      const onlyKey = keys[0]!;
      const inner = current[onlyKey];
      if ((COMMON_ENVELOPES as readonly string[]).includes(onlyKey) && isPlainObject(inner)) {
        if (!firstEnvelopeKey) firstEnvelopeKey = onlyKey;
        envelopePath.push(onlyKey);
        bestJaccard = Math.max(bestJaccard, jaccardSimilarity(Object.keys(inner), baselineKeys));
        current = inner;
        continue;
      }
    }
    break;
  }

  if (firstEnvelopeKey && bestJaccard >= jaccardThreshold) {
    return { envelopeKey: firstEnvelopeKey, envelopePath, unwrapped: current, jaccard: bestJaccard };
  }

  // Reset before checking meta-sibling wrappers (e.g. { meta: {...}, data: {...} })
  let siblingEnvelopeKey: string | null = null;
  let siblingUnwrapped: Record<string, unknown> = payload;
  let siblingBestJaccard = 0;

  for (const candidateKey of COMMON_ENVELOPES) {
    const inner = payload[candidateKey];
    if (!isPlainObject(inner)) continue;
    const score = jaccardSimilarity(Object.keys(inner), baselineKeys);
    if (score >= jaccardThreshold && score > siblingBestJaccard) {
      siblingBestJaccard = score;
      siblingEnvelopeKey = candidateKey;
      siblingUnwrapped = inner;
    }
  }

  return {
    envelopeKey: siblingEnvelopeKey,
    envelopePath: siblingEnvelopeKey ? [siblingEnvelopeKey] : [],
    unwrapped: siblingEnvelopeKey ? siblingUnwrapped : payload,
    jaccard: siblingEnvelopeKey ? siblingBestJaccard : bestJaccard,
  };
}
