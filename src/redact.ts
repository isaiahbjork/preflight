/** Field names whose values are credentials: blanked wherever they appear, at any depth. */
export const SECRET_FIELD = /pass(word|wd)?|secret|token|api_?key/i;

export const BLANK = "********";

const JSON_STRING_PAIR = /"((?:[^"\\]|\\.)*)"(\s*:\s*)"(?:[^"\\]|\\.)*"/g;
const JWT = /\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*/g;

/**
 * Blanks credentials in text that is about to be shown: the value of any JSON field with a secret-like
 * name, at any depth, and anything shaped like a JWT. Known secrets (this run's own passwords and tokens)
 * are blanked separately, by value, because they can turn up anywhere.
 */
export function scrub(text: string): string {
  return text
    .replace(JSON_STRING_PAIR, (pair, key: string, sep: string) =>
      SECRET_FIELD.test(key) ? `"${key}"${sep}"${BLANK}"` : pair,
    )
    .replace(JWT, BLANK);
}

/** The same rule for a value that hasn't been serialised yet (a request body). */
export function redactValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(redactValue);
  if (!value || typeof value !== "object") return value;
  return Object.fromEntries(
    Object.entries(value).map(([k, v]) => [
      k,
      SECRET_FIELD.test(k) && (typeof v === "string" || typeof v === "number") ? BLANK : redactValue(v),
    ]),
  );
}
