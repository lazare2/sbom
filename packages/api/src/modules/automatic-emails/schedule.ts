import { addDays, firstWorkingDayOfMonth, isWorkingDay, localDate, zonedTimeToUtc } from "../reports/period.js";
import type { EmailPeriod } from "./email-data.js";

/** When a scheduled email is due, and which days it covers. */

export interface DuePeriod {
  /** One message per recipient for each of these. */
  key: string;
  dueAt: Date;
  /** Not sent after this: yesterday's summary is of no use tomorrow. */
  expiresAt: Date;
  period: EmailPeriod;
}

function at(day: string, time: string, timeZone: string): Date {
  const [y, m, d] = day.split("-").map(Number);
  const [hour, minute] = time.split(":").map(Number);
  return zonedTimeToUtc(y!, m!, d!, hour!, minute!, timeZone);
}

/**
 * The period to send now, or null. Only today's daily email and this month's monthly one are ever
 * due, so a server that was down never sends a backlog.
 */
export function duePeriod(input: {
  trigger: "daily" | "monthly";
  sendTime: string;
  weekdaysOnly: boolean;
  timeZone: string;
  now: Date;
}): DuePeriod | null {
  const { timeZone, now } = input;
  const today = localDate(now, timeZone);

  if (input.trigger === "daily") {
    const dueAt = at(today, input.sendTime, timeZone);
    if (now < dueAt) return null;
    const noon = at(today, "12:00", timeZone);
    if (input.weekdaysOnly && !isWorkingDay(noon, timeZone)) return null;
    // Monday covers Friday to Sunday, so nothing that happened at the weekend is lost.
    const monday = isWorkingDay(noon, timeZone) && !isWorkingDay(at(addDays(today, -1), "12:00", timeZone), timeZone);
    const days = input.weekdaysOnly && monday ? 3 : 1;
    return {
      key: today,
      dueAt,
      expiresAt: at(addDays(today, 1), "00:00", timeZone),
      period: { from: addDays(today, -days), to: addDays(today, -1) },
    };
  }

  const firstDay = localDate(firstWorkingDayOfMonth(now, timeZone, 12), timeZone);
  const dueAt = at(firstDay, input.sendTime, timeZone);
  if (now < dueAt) return null;
  const thisMonth = `${today.slice(0, 7)}-01`;
  const to = addDays(thisMonth, -1);
  const nextMonth = `${addDays(thisMonth, 32).slice(0, 7)}-01`;
  return {
    key: to.slice(0, 7),
    dueAt,
    expiresAt: at(nextMonth, "00:00", timeZone),
    period: { from: `${to.slice(0, 7)}-01`, to },
  };
}

/** Waits between tries: six tries over about 17 hours. */
export const RETRY_MINUTES = [5, 15, 60, 240, 720] as const;

export function nextAttempt(attempts: number, now: Date, expiresAt: Date | null): Date | null {
  const minutes = RETRY_MINUTES[attempts - 1];
  if (minutes === undefined) return null;
  const next = new Date(now.getTime() + minutes * 60_000);
  return expiresAt && next >= expiresAt ? null : next;
}
