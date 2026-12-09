// All UI timestamps are displayed in KST (UTC+9), regardless of the browser's
// local timezone. The database continues to store UTC timestamptz values.
export const DISPLAY_TIME_ZONE = "Asia/Seoul";

type DateInput = string | number | Date | null | undefined;

function parseDate(input: DateInput): Date | null {
  if (input === null || input === undefined || input === "") return null;
  const d = input instanceof Date ? input : new Date(input);
  return Number.isNaN(d.getTime()) ? null : d;
}

function parts(d: Date) {
  const p = new Intl.DateTimeFormat("en-CA", {
    timeZone: DISPLAY_TIME_ZONE,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).formatToParts(d);
  const get = (type: string) => p.find((x) => x.type === type)?.value ?? "";
  return {
    y: get("year"),
    m: get("month"),
    d: get("day"),
    h: get("hour"),
    mi: get("minute"),
    s: get("second"),
  };
}

export function formatDateTime(input: DateInput): string {
  const d = parseDate(input);
  if (!d) return "—";
  const x = parts(d);
  return `${x.y}/${x.m}/${x.d} ${x.h}:${x.mi}:${x.s}`;
}

export function formatDate(input: DateInput): string {
  const d = parseDate(input);
  if (!d) return "—";
  const x = parts(d);
  return `${x.y}/${x.m}/${x.d}`;
}

export function formatShortDate(input: DateInput): string {
  const d = parseDate(input);
  if (!d) return "—";
  const x = parts(d);
  return `${x.m}/${x.d}`;
}

export function formatShortDateTime(input: DateInput): string {
  const d = parseDate(input);
  if (!d) return "—";
  const x = parts(d);
  return `${x.m}-${x.d} ${x.h}:${x.mi}`;
}

export function formatTime(input: DateInput): string {
  const d = parseDate(input);
  if (!d) return "—";
  const x = parts(d);
  return `${x.h}:${x.mi}:${x.s}`;
}

export function formatLogTimestamp(input: DateInput): string {
  const d = parseDate(input);
  if (!d) return "—";
  const x = parts(d);
  return `${x.y}-${x.m}-${x.d} ${x.h}:${x.mi}:${x.s}`;
}
