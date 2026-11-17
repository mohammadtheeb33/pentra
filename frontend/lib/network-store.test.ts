import { afterEach, describe, expect, it } from "vitest";
import { pickNetwork, storedNetwork, storeNetwork } from "@/lib/network-store";

const networks = [{ id: "a" }, { id: "b" }];

describe("current network", () => {
  afterEach(() => { try { window.localStorage.clear(); } catch { /* no storage */ } });

  it("keeps the stored network while it is listed", () => {
    expect(pickNetwork(networks, "b")?.id).toBe("b");
  });

  it("falls back to the first network when the stored one is gone or unknown", () => {
    expect(pickNetwork(networks, "archived")?.id).toBe("a");
    expect(pickNetwork(networks, null)?.id).toBe("a");
  });

  it("has no network without networks", () => {
    expect(pickNetwork([], "a")).toBeNull();
  });

  it("remembers the choice per workspace", () => {
    if (typeof window === "undefined") return;
    storeNetwork("w1", "a");
    storeNetwork("w2", "b");
    expect(storedNetwork("w1")).toBe("a");
    expect(storedNetwork("w2")).toBe("b");
    storeNetwork("w1", null);
    expect(storedNetwork("w1")).toBeNull();
  });
});
