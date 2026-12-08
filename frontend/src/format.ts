import type { PublicConfig } from "./types";

type Clock = Pick<PublicConfig, "timezone" | "calendar">;
const nf = new Intl.NumberFormat("en-US");
export const number = (value: number) => nf.format(value);

/** "YYYY/MM/DD HH:mm:ss" in the configured time zone and calendar (Gregorian or Persian). */
export function timestamp(date: Date, clock: Clock): string {
  const parts = Object.fromEntries(new Intl.DateTimeFormat(`en-u-ca-${clock.calendar}-nu-latn`, {
    timeZone: clock.timezone, year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
  }).formatToParts(date).map(part => [part.type, part.value]));
  return `${parts.year}/${parts.month}/${parts.day} ${parts.hour}:${parts.minute}:${parts.second}`;
}

function zoneOffsetMs(utc: number, timezone: string): number {
  const parts = Object.fromEntries(new Intl.DateTimeFormat("en-US", { timeZone: timezone, hourCycle: "h23",
    year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" })
    .formatToParts(new Date(utc)).map(part => [part.type, Number(part.value)]));
  return Date.UTC(parts.year, parts.month - 1, parts.day, parts.hour, parts.minute, parts.second) - Math.floor(utc / 1000) * 1000;
}

/** Converts a wall-clock "YYYY-MM-DDTHH:mm" in the configured zone to an ISO UTC string. */
export function wallTimeToIso(value: string, timezone: string): string | null {
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})$/.exec(value);
  if (!match) return null;
  const [, y, mo, d, h, mi] = match.map(Number);
  const guess = Date.UTC(y, mo - 1, d, h, mi);
  let utc = guess - zoneOffsetMs(guess, timezone);
  utc = guess - zoneOffsetMs(utc, timezone);
  return new Date(utc).toISOString().replace(".000Z", "Z");
}

export function bytes(value: number): string {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let size = value, unit = 0;
  while (size >= 1024 && unit < units.length - 1) { size /= 1024; unit += 1; }
  return `${unit ? size.toFixed(1) : size} ${units[unit]}`;
}
