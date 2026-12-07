"""
Payment schedules: is someone on track, behind or ahead?

Any loan can carry a schedule (amount + how often + first due date). A loan
with a total stops being due once the total is reached; an "ongoing" one (rent,
a phone plan) never ends. Each due date counts on the day itself, so rent paid
in advance is "due" on the first day of the week it covers.
"""
import calendar
from datetime import date, timedelta

FREQUENCIES = ("weekly", "fortnightly", "monthly")
PERIOD_NAME = {"weekly": "week", "fortnightly": "fortnight", "monthly": "month"}

# What each kind of arrangement is called on the lender's pages and on the
# shared link. "loan" keeps the app's original wording.
WORDING = {
    "loan": {"thing": "loan", "Thing": "Loan", "person": "Borrower"},
    "rent": {"thing": "rent", "Thing": "Rent", "person": "Tenant"},
    "payments": {"thing": "payments", "Thing": "Payments", "person": "Payer"},
}


def wording_for(key):
    return WORDING.get(key or "loan", WORDING["loan"])


def _parse(d):
    if isinstance(d, date):
        return d
    return date.fromisoformat(str(d)[:10])


def due_date(start, frequency, k):
    """The k-th due date (k = 0 is the start date)."""
    if frequency == "weekly":
        return start + timedelta(weeks=k)
    if frequency == "fortnightly":
        return start + timedelta(weeks=2 * k)
    month0 = start.month - 1 + k
    year, month = start.year + month0 // 12, month0 % 12 + 1
    return date(year, month, min(start.day, calendar.monthrange(year, month)[1]))


def count_due(start, frequency, today):
    """How many due dates fall on or before today."""
    if today < start:
        return 0
    if frequency == "weekly":
        return (today - start).days // 7 + 1
    if frequency == "fortnightly":
        return (today - start).days // 14 + 1
    k = (today.year - start.year) * 12 + today.month - start.month + 1
    while k > 0 and due_date(start, frequency, k - 1) > today:
        k -= 1
    return k


def schedule_status(start, frequency, per_payment, paid, total=None, today=None, end=None):
    """
    Where a schedule stands today. Returns None when there's no usable
    schedule (missing start, amount or frequency).

    `total` is the loan amount; None means ongoing (no end amount).
    `end` is the last day an ongoing item ran (a tenant moved out): nothing
    falls due after it, and once today is past it the item is "ended".
    """
    if not start or not per_payment or per_payment <= 0 or frequency not in FREQUENCIES:
        return None
    start = _parse(start)
    today = today or date.today()
    paid = paid or 0.0
    end = _parse(end) if end else None
    ended = bool(end and today >= end)
    charge_until = min(today, end) if end else today

    n_due = count_due(start, frequency, charge_until)
    expected = n_due * per_payment
    if total is not None:
        expected = min(expected, total)
    balance = round(expected - paid, 2)  # > 0 behind, < 0 ahead

    # The first due date the payments so far don't fully cover: that's when
    # the next payment is really needed (in the past if they're behind).
    covered = int((paid + 0.005) // per_payment)
    next_due = due_date(start, frequency, covered)
    next_amount = round((covered + 1) * per_payment - paid, 2)
    if total is not None:
        next_amount = min(next_amount, round(total - paid, 2))

    if end and next_due > end:
        next_due, next_amount = None, 0.0  # nothing more falls due

    if total is not None and paid >= total - 0.005:
        state, next_due, next_amount = "paid_off", None, 0.0
    elif ended:
        state, next_due, next_amount = "ended", None, 0.0
    elif today < start and paid < 0.005:
        state = "not_started"
    elif balance > 0.005:
        state = "behind"
    elif balance < -0.005:
        state = "ahead"
    else:
        state = "up_to_date"

    period = PERIOD_NAME[frequency]
    periods = abs(balance) / per_payment
    if periods >= 0.95 or periods < 0.05:
        n = round(periods)
        periods_text = f"{n} {period}{'' if n == 1 else 's'}"
    else:
        periods_text = f"{periods:.1f} of a {period}"

    return {
        "state": state,
        "expected": round(expected, 2),
        "paid": round(paid, 2),
        "balance": balance,
        "amount": abs(balance),
        "periods_text": periods_text,
        "next_due": next_due.isoformat() if next_due else None,
        "next_amount": next_amount,
        "per_payment": per_payment,
        "frequency": frequency,
        "period": period,
        "start": start.isoformat(),
        "end": end.isoformat() if end else None,
        "overdue": bool(next_due and next_due <= today and state == "behind"),
    }


def _col(row, name, default=None):
    try:
        return row[name] if name in row.keys() else default
    except AttributeError:
        return row.get(name, default)


def loan_schedule(row, fields, paid, today=None):
    """
    Schedule facts for one loan row (needs schedule_start / ongoing / wording
    columns selected) and its decrypted fields. Returns a dict with
    ongoing, wording key, wording labels, status (or None) and the amount to
    treat as the loan's total — for an ongoing one, what's been due so far.
    """
    ongoing = bool(_col(row, "ongoing", 0))
    key = _col(row, "wording", "loan") or "loan"
    status = schedule_status(
        _col(row, "schedule_start"),
        fields.get("repayment_frequency"),
        fields.get("repayment_amount"),
        paid,
        total=None if ongoing else (fields.get("amount") or 0.0),
        today=today,
        end=_col(row, "schedule_end"),
    )
    if ongoing:
        total = status["expected"] if status else 0.0
    else:
        total = fields.get("amount") or 0.0
    return {
        "ongoing": ongoing,
        "wording_key": key,
        "w": wording_for(key),
        "status": status,
        "total": total,
        "schedule_start": _col(row, "schedule_start"),
        "schedule_end": _col(row, "schedule_end"),
        "ended": bool(status and status["state"] == "ended"),
    }


def build_ledger(sched, payments, date_borrowed=None, today=None):
    """
    Charges and payments in date order with a running balance (positive =
    owing). For an ongoing item each period due so far is a charge; for a
    loan the whole amount is one charge on the date borrowed.

    `payments` are rows/tuples of (id, date, description, amount, ...).
    Returns a list of dicts: date, description, charge, paid, balance.
    """
    today = today or date.today()
    entries = []
    st = sched.get("status") if sched else None
    if sched and sched["ongoing"]:
        if not st:
            return []
        start = _parse(st["start"])
        thing = sched["w"]["Thing"]
        until = min(today, _parse(st["end"])) if st.get("end") else today
        for k in range(count_due(start, st["frequency"], until)):
            d = due_date(start, st["frequency"], k)
            end = due_date(start, st["frequency"], k + 1) - timedelta(days=1)
            entries.append((d.isoformat(), 0, f"{thing} {d.day} {d:%b} – {end.day} {end:%b %Y}",
                            st["per_payment"], 0.0))
    elif date_borrowed and sched and sched["total"]:
        desc = "Amount borrowed" if sched["wording_key"] == "loan" else sched["w"]["Thing"]
        entries.append((str(date_borrowed)[:10], 0, desc, sched["total"], 0.0))
    for p in payments:
        entries.append((str(p[1])[:10], 1, p[2], 0.0, float(p[3] or 0)))
    entries.sort(key=lambda e: (e[0], e[1]))
    balance, out = 0.0, []
    for d, _, desc, charge, paid in entries:
        balance = round(balance + charge - paid, 2)
        out.append({"date": d, "description": desc, "charge": charge, "paid": paid, "balance": balance})
    return out
