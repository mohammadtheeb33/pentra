import { describe, expect, it } from "vitest";
import { ago, fillHours, percent, rangeCovering, score, severityClass, shortId } from "@/lib/format";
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

  it("reports ages and shares without inventing values", () => {
    const now = Date.parse("2026-10-29T12:00:00Z");
    expect(ago("2026-10-29T11:59:30Z", now)).toBe("just now");
    expect(ago("2026-10-29T09:00:00Z", now)).toBe("3 h ago");
    expect(ago("2026-10-21T12:00:00Z", now)).toBe("8 d ago");
    expect(ago(null, now)).toBe("never");
    expect(percent(1, 4)).toBe("25.0%");
    expect(percent(1, 0)).toBe("—");
  });

  it("finds the smallest range containing the newest record", () => {
    const now = Date.parse("2026-10-29T12:00:00Z");
    const ranges = [1, 24, 168, 720];
    expect(rangeCovering("2026-10-29T11:30:00Z", ranges, now)).toBe(1);
    expect(rangeCovering("2026-10-21T18:52:00Z", ranges, now)).toBe(720);
    expect(rangeCovering("2026-08-01T00:00:00Z", ranges, now)).toBeNull();
    expect(rangeCovering(null, ranges, now)).toBeNull();
  });

  it("fills hours the server returned no rows for with zero", () => {
    const now = Date.parse("2026-10-29T12:30:00Z");
    const filled = fillHours([{ at: "2026-10-29T10:00:00Z", count: 4 }], 3, now);
    expect(filled.map(point => point.count)).toEqual([0, 4, 0, 0]);
    expect(filled[0].at).toBe("2026-10-29T09:00:00.000Z");
    expect(filled[3].at).toBe("2026-10-29T12:00:00.000Z");
  });
});
