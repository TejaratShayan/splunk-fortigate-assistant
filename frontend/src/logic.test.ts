import { describe, expect, it } from "vitest";
import { describeFilters, filtersFromForm, pivotFor, requestFromFilters, rowFilters, validateFilters, withFilters } from "./filters";
import { bytes, timestamp, wallTimeToIso } from "./format";
import { toCsv } from "./Results";

const clock = { timezone: "UTC", calendar: "gregory" as const };

describe("filters", () => {
  it("only offers observed single values as filters", () => {
    expect(pivotFor("dstport", "443")).toMatchObject({ filter: "port", value: "443" });
    expect(pivotFor("dstport", "(missing)")).toBeNull();
    expect(pivotFor("srcip", ["192.0.2.1", "192.0.2.2"])).toBeNull();
    expect(pivotFor("firewall", 'x" OR index=*')).toBeNull();
    expect(rowFilters({ devname: "FGT-EDGE-01", devid: "FGVM01DEMO000001", policyid: "22", log_count: "3" }))
      .toEqual([["firewall", "FGT-EDGE-01"], ["policy_id", "22"]]);
  });

  it("round-trips the form without the question and builds a request", () => {
    const data = new FormData();
    for (const [k, v] of [["question", "private words"], ["destination_ip", "198.51.100.20"], ["nat", "any"], ["view", "usage"], ["period", "day"], ["blocked_only", "on"]]) data.set(k, v);
    const saved = filtersFromForm(data);
    expect(saved.toString()).toBe("destination_ip=198.51.100.20&period=day&view=usage&blocked_only=1");
    expect(validateFilters(saved)).toBe("");
    expect(requestFromFilters(saved, "", v => v)).toMatchObject({ destination_ip: "198.51.100.20", view: "usage", blocked_only: true, nat: "any", port: null });
    expect(validateFilters(new URLSearchParams("period=day"))).not.toBe("");
    expect(describeFilters(withFilters(saved, [["policy_id", "22"]], "events"))).toBe("dst 198.51.100.20 · policy 22 · blocked · Individual events · Last 24 hours");
  });
});

describe("format", () => {
  it("formats in the configured zone and calendar", () => {
    const date = new Date("2026-03-21T08:30:00Z");
    expect(timestamp(date, clock)).toBe("2026/03/21 08:30:00");
    expect(timestamp(date, { timezone: "Asia/Tehran", calendar: "persian" })).toBe("1405/01/01 12:00:00");
  });

  it("converts wall time in a zone to UTC", () => {
    expect(wallTimeToIso("2026-01-10T08:00", "Asia/Tehran")).toBe("2026-01-10T04:30:00Z");
    expect(wallTimeToIso("2026-07-01T12:00", "Europe/Berlin")).toBe("2026-07-01T10:00:00Z");
    expect(wallTimeToIso("nope", "UTC")).toBeNull();
    expect(bytes(2048)).toBe("2.0 KB");
  });

  it("writes spreadsheet-safe CSV", () => {
    const csv = toCsv(["srcip", "policy_name"], [{ srcip: "192.0.2.1", policy_name: '=HYPERLINK("x")' }], clock);
    expect(csv.startsWith('﻿"Source IP","Policy name"')).toBe(true);
    expect(csv).toContain(`"'=HYPERLINK(""x"")"`);
  });
});
