/**
 * Field names whose values are credentials: blanked wherever they appear, at any depth. "passport" and
 * the like are not credentials and are left alone.
 */
export const SECRET_FIELD =
  /pass(?!port)(word|wd|phrase)?|\bpwd\b|secret|token|api[_-]?key|private[_-]?key|authorization|cookie|credential|session[_-]?id/i;

export const BLANK = "********";

/** A canary value this run wrote ("preflight-1a2b3c-07"): it is the proof, never a secret. */
const CANARY = /^preflight-[0-9a-f]{6}-\d+/;

const STRING = String.raw`"(?:[^"\\]|\\.)*"`;
const VALUE = String.raw`(?:${STRING}|-?\d+(?:\.\d+)?|\[\s*(?:${STRING}\s*,?\s*)*\])`;
/** "key": value, where value is a string, a number, or an array of strings. */
const JSON_PAIR = new RegExp(String.raw`"((?:[^"\\]|\\.)*)"(\s*:\s*)(${VALUE})`, "g");
/** The same inside a JSON string that holds JSON: \"key\":\"value\". */
const ESCAPED_PAIR = /\\"([^"\\]*)\\"(\s*:\s*)\\"((?:[^"\\]|\\[^"])*)\\"/g;

/** Shapes that are credentials whatever field holds them. */
const KEY_SHAPES = [
  /\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*/g, // JWT
  /\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,}/g, // Stripe
  /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}/g, // Anthropic, OpenAI
  /\bgh[pousr]_[A-Za-z0-9]{20,}/g, // GitHub
  /\bAKIA[0-9A-Z]{16}\b/g, // AWS access key id
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/g, // Slack
];

/**
 * Blanks credentials in text that is about to be shown: the value of any JSON field with a secret-like
 * name, at any depth (also inside a JSON string), and anything shaped like a JWT or a well-known API key.
 * Known secrets (this run's own passwords and tokens) are blanked separately, by value, because they can
 * turn up anywhere.
 */
export function scrub(text: string): string {
  let out = text
    .replace(JSON_PAIR, (pair, key: string, sep: string, value: string) =>
      SECRET_FIELD.test(key) && !CANARY.test(value.replace(/^"/, "")) ? `"${key}"${sep}"${BLANK}"` : pair,
    )
    .replace(ESCAPED_PAIR, (pair, key: string, sep: string, value: string) =>
      SECRET_FIELD.test(key) && !CANARY.test(value) ? `\\"${key}\\"${sep}\\"${BLANK}\\"` : pair,
    );
  for (const shape of KEY_SHAPES) out = out.replace(shape, BLANK);
  return out;
}

/** The same rule for a value that hasn't been serialised yet (a request body). */
export function redactValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(redactValue);
  if (!value || typeof value !== "object") return value;
  return Object.fromEntries(
    Object.entries(value).map(([k, v]) => [
      k,
      SECRET_FIELD.test(k) && v !== null && typeof v !== "object" && !CANARY.test(String(v))
        ? BLANK
        : SECRET_FIELD.test(k) && Array.isArray(v)
          ? v.map(() => BLANK)
          : redactValue(v),
    ]),
  );
}
