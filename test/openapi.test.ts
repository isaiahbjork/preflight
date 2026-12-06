import { describe, expect, it } from "vitest";
import { readOpenApi, resourceForField, singular } from "../src/api/openapi.ts";

describe("readOpenApi", () => {
  const resources = readOpenApi("examples/rent-ledger/api/openapi.yaml", [
    "/auth/login",
    "/auth/signup",
    "/me",
  ]);
  const by = (name: string) => resources.find((r) => r.name === name)!;

  it("groups routes into resources", () => {
    expect(resources.map((r) => r.name)).toEqual(["properties", "leases", "payments", "tickets"]);
    expect(Object.keys(by("leases").routes).sort()).toEqual(["create", "delete", "list", "read", "update"]);
  });

  it("treats a path under a record as a nested list when it can be created, and as a read when not", () => {
    expect(by("payments").parent).toEqual({ resource: "leases", param: "leaseId" });
    expect(by("payments").collection).toBe("/leases/{leaseId}/payments");
    expect(by("payments").extraReads.map((r) => r.path)).toEqual(["/payments/{id}/receipt"]);
    expect(resources.find((r) => r.name === "receipt")).toBeUndefined();
  });

  it("resolves $refs in request bodies", () => {
    expect(by("leases").routes.create?.body?.required).toContain("property_id");
    expect(by("tickets").routes.update?.body?.properties?.status?.enum).toEqual([
      "open",
      "scheduled",
      "done",
    ]);
  });
});

describe("field names", () => {
  it("maps a foreign-key field to its resource", () => {
    const names = ["properties", "leases", "addresses", "boxes"];
    expect(resourceForField("property_id", names)).toBe("properties");
    expect(resourceForField("leaseId", names)).toBe("leases");
    expect(resourceForField("address_id", names)).toBe("addresses");
    expect(resourceForField("org_id", names)).toBeUndefined();
    expect(resourceForField("name", names)).toBeUndefined();
    expect(singular("boxes")).toBe("box");
  });
});
