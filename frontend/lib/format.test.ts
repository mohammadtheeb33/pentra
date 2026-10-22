import { describe, expect, it } from "vitest";
import { score, severityClass, shortId } from "@/lib/format";
import { queryString } from "@/lib/api";

describe("operator formatting", () => {
  it("keeps missing scores distinct from zero", () => {
    expect(score(null)).toBe("—");
    expect(score(0)).toBe("0.000");
    expect(severityClass("critical")).toBe("severity-critical");
    expect(shortId(null)).toBe("—");
  });

  it("encodes only provided query filters", () => {
    expect(queryString({ page: 1, host: "lab a", known: false, status: undefined })).toBe("page=1&host=lab+a&known=false");
  });
});
