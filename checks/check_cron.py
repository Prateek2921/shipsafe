#!/usr/bin/env python3
"""Explain, validate and safety-check a five-field cron expression.

Usage: python check_cron.py --expr "*/15 9-17 * * 1-5" [--count 5] [--from ISO]
Exit codes: 0 valid, 2 invalid expression.
"""

import argparse
import sys
from datetime import datetime, timedelta, timezone

RANGES = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)]
NAMES = ["minute", "hour", "day of month", "month", "day of week"]
DOW = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"]
MONTHS = ["", "January", "February", "March", "April", "May", "June", "July",
          "August", "September", "October", "November", "December"]


def parse_field(text, index):
    low, high = RANGES[index]
    values = set()
    for part in text.split(","):
        if not part:
            raise ValueError("empty list item in %s" % NAMES[index])
        step = 1
        base = part
        if "/" in part:
            base, raw_step = part.split("/", 1)
            if not raw_step.isdigit() or int(raw_step) < 1:
                raise ValueError("bad step %r in %s" % (raw_step, NAMES[index]))
            step = int(raw_step)
        if base == "*":
            start, end = low, high
        elif "-" in base:
            raw_start, raw_end = base.split("-", 1)
            if not raw_start.isdigit() or not raw_end.isdigit():
                raise ValueError("bad range %r in %s" % (base, NAMES[index]))
            start, end = int(raw_start), int(raw_end)
        elif base.isdigit():
            start = end = int(base)
        else:
            raise ValueError("bad value %r in %s" % (base, NAMES[index]))
        if start < low or end > high or start > end:
            raise ValueError("%s must be %d-%d" % (NAMES[index], low, high))
        for value in range(start, end + 1, step):
            values.add(value)
    if index == 4:
        values = {0 if value == 7 else value for value in values}
    return values


def minute_phrase(values):
    if values == set(range(60)):
        return "every minute"
    ordered = sorted(values)
    if len(ordered) == 1:
        return "at minute %d" % ordered[0]
    if len(ordered) <= 6:
        return "at minutes %s" % ", ".join(map(str, ordered))
    return "at %d of every 60 minutes" % len(ordered)


def hour_phrase(values):
    if values == set(range(24)):
        return "of every hour"
    ordered = sorted(values)
    if len(ordered) == 1:
        return "during hour %d" % ordered[0]
    if len(ordered) <= 6:
        return "during hours %s" % ", ".join(map(str, ordered))
    return "during %d of the 24 hours" % len(ordered)


def day_matches(moment, days, months, weekdays, dom_restricted, dow_restricted):
    dom_ok = moment.day in days
    dow_ok = (moment.weekday() + 1) % 7 in weekdays
    if dom_restricted and dow_restricted:
        return dom_ok or dow_ok
    return dom_ok and dow_ok


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--expr", required=True)
    parser.add_argument("--count", type=int, default=5)
    parser.add_argument("--from", dest="start", default=None,
                        help="ISO start time, default now (UTC)")
    args = parser.parse_args()

    fields = args.expr.split()
    if len(fields) != 5:
        print("INVALID: expected 5 fields, got %d. Macros like @daily and "
              "six-field cron are not supported." % len(fields))
        return 2

    try:
        parsed = [parse_field(text, index) for index, text in enumerate(fields)]
    except ValueError as exc:
        print("INVALID: %s" % exc)
        return 2

    minutes, hours, days, months, weekdays = parsed
    dom_restricted = fields[2] != "*"
    dow_restricted = fields[4] != "*"

    if args.start:
        start = datetime.fromisoformat(args.start.replace("Z", "+00:00"))
        if start.tzinfo is None:
            start = start.replace(tzinfo=timezone.utc)
        start = start.astimezone(timezone.utc)
    else:
        start = datetime.now(timezone.utc)

    runs = []
    moment = start.replace(second=0, microsecond=0) + timedelta(minutes=1)
    limit = start + timedelta(days=366)
    while moment <= limit and len(runs) < max(1, args.count):
        if (moment.minute in minutes and moment.hour in hours
                and moment.month in months
                and day_matches(moment, days, months, weekdays,
                                dom_restricted, dow_restricted)):
            runs.append(moment)
        moment += timedelta(minutes=1)

    warnings = []
    per_day = len(minutes) * len(hours)
    if per_day >= 1440:
        warnings.append(("high", "Runs every minute.",
                         "Expect load; add a lock so runs cannot overlap."))
    elif per_day > 96:
        warnings.append(("high", "Runs more than %d times a day." % per_day,
                         "Question whether the job needs this frequency."))
    if dom_restricted and dow_restricted:
        warnings.append(("medium", "Both day-of-month and day-of-week are set.",
                         "Cron matches either one, not both. Use one field and "
                         "filter inside the job."))
    if len(hours) == 1 and len(minutes) == 1 and not dom_restricted and not dow_restricted:
        warnings.append(("medium", "Every run lands on the same minute.",
                         "Add a random offset to avoid a load spike at :%02d." % min(minutes)))
    if dom_restricted and any(day in days for day in (29, 30, 31)):
        warnings.append(("low", "Day-of-month 29-31 skips shorter months.",
                         "Use day 28 or the last-day pattern instead."))

    lines = []
    lines.append("**Verdict: VALID%s**" % (" WITH WARNINGS" if warnings else ""))
    lines.append("")
    if set(weekdays) == {1, 2, 3, 4, 5}:
        weekday_text = "on weekdays"
    elif set(weekdays) == set(range(7)):
        weekday_text = "on any day of the week"
    else:
        weekday_text = "on " + ", ".join(DOW[day] for day in sorted(weekdays))
    day_text = ("every day" if not dom_restricted
                else "on days " + ", ".join(map(str, sorted(days))))
    month_text = ("every month" if fields[3] == "*"
                  else "in " + ", ".join(MONTHS[m] for m in sorted(months)))
    lines.append("In plain words: runs %s %s, %s, %s, %s." % (
        minute_phrase(minutes), hour_phrase(hours), day_text, month_text, weekday_text))
    lines.append("")
    lines.append("Next runs (UTC):")
    if runs:
        for run in runs:
            lines.append("- %s" % run.strftime("%Y-%m-%d %H:%M"))
    else:
        lines.append("- none within 366 days")
    lines.append("")
    if warnings:
        lines.append("| Severity | Warning | Safer option |")
        lines.append("| --- | --- | --- |")
        for severity, message, fix in warnings:
            lines.append("| %s | %s | %s |" % (severity, message, fix))
    else:
        lines.append("No safety warnings.")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
