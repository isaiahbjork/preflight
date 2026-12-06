import { describe, expect, it } from "vitest";
import { contains, type Call } from "../src/api/target.ts";
import { redactValue, scrub } from "../src/redact.ts";

describe("scrub", () => {
  it("blanks credential fields at any depth, whatever their value's type", () => {
    const text = JSON.stringify({
      users: [{ name: "cy", password: "cy123", pin: 4, pwd: 9911, profile: { private_key: "-----BEGIN" } }],
      tokens: ["t-one", "t-two"],
      headers: { "x-api-key": "k-123", authorization: "Bearer abc", cookie: "sid=1" },
      numeric: { passcode: 123456 },
    });
    const out = scrub(text);
    for (const secret of [
      "cy123",
      "9911",
      "BEGIN",
      "t-one",
      "t-two",
      "k-123",
      "Bearer abc",
      "sid=1",
      "123456",
    ])
      expect(out).not.toContain(secret);
    expect(out).toContain('"name":"cy"');
  });

  it("blanks JSON held inside a string, and well-known key shapes in any field", () => {
    const text = JSON.stringify({
      payload: JSON.stringify({ password: "hunter22" }),
      note: "rotate sk_live_51HxAbCdEfGhIjKlMn and eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2ln",
    });
    const out = scrub(text);
    expect(out).not.toContain("hunter22");
    expect(out).not.toContain("sk_live_51HxAbCdEfGhIjKlMn");
    expect(out).not.toContain("eyJhbGci");
  });

  it("leaves non-credentials alone, including the run's own canary values", () => {
    const text = JSON.stringify({ passport_number: "X1234", secret: "preflight-1a2b3c-07", title: "t" });
    expect(scrub(text)).toBe(text);
    expect(redactValue({ secret: "preflight-1a2b3c-07", password: "x", tokens: ["a"] })).toEqual({
      secret: "preflight-1a2b3c-07",
      password: "********",
      tokens: ["********"],
    });
  });
});

describe("contains, for a record with no text field to mark", () => {
  const call = (body: unknown): Call => ({
    route: "GET /items",
    status: 200,
    ok: true,
    body,
    text: JSON.stringify(body),
    sent: "GET /items",
    repro: "",
  });

  it("matches a numeric id only under an id-like key", () => {
    expect(contains(call([{ id: 11, quantity: 1 }]), { id: "1" })).toBe(false);
    expect(contains(call([{ id: 1, quantity: 3 }]), { id: "1" })).toBe(true);
    expect(contains(call({ data: [{ item_id: 1 }] }), { id: "1" })).toBe(true);
  });

  it("matches a distinctive string id under any key, but not as part of another value", () => {
    expect(contains(call({ users: [{ username: "preflight_b" }] }), { id: "preflight_b" })).toBe(true);
    expect(contains(call({ note: "see preflight_b" }), { id: "preflight_b" })).toBe(false);
  });
});
