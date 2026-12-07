"""Payment schedules: behind / ahead / up to date, and ongoing (rent-style) items."""
from datetime import date, timedelta
import sqlite3

from conftest import borrower_token_for
from services.schedule import schedule_status, count_due, due_date

START = date(2026, 11, 2)  # a Monday


def test_rent_paid_in_advance_then_short():
    # Day one: $280/wk, nothing paid yet -> one week due
    st = schedule_status(START, "weekly", 280, 0, today=START)
    assert st["state"] == "behind" and st["amount"] == 280

    # Paid $900 on day one: 3 weeks covered, $220 left on week 4
    st = schedule_status(START, "weekly", 280, 900, today=START)
    assert st["state"] == "ahead" and st["amount"] == 620
    assert st["next_due"] == "2026-11-23" and st["next_amount"] == 220

    # Four weeks in (week 4 due), still only $900 -> $220 behind
    st = schedule_status(START, "weekly", 280, 900, today=START + timedelta(days=21))
    assert st["state"] == "behind" and st["amount"] == 220
    assert st["periods_text"] == "0.8 of a week"
    assert st["next_due"] == "2026-11-23"


def test_up_to_date_and_not_started():
    st = schedule_status(START, "weekly", 280, 560, today=START + timedelta(days=10))
    assert st["state"] == "up_to_date" and st["next_due"] == "2026-11-16"
    st = schedule_status(START, "weekly", 280, 0, today=START - timedelta(days=1))
    assert st["state"] == "not_started"


def test_loan_total_caps_what_is_due():
    st = schedule_status(START, "weekly", 100, 250, total=250, today=START + timedelta(days=70))
    assert st["state"] == "paid_off" and st["next_due"] is None
    st = schedule_status(START, "weekly", 100, 200, total=250, today=START + timedelta(days=70))
    assert st["state"] == "behind" and st["amount"] == 50 and st["next_amount"] == 50


def test_monthly_clamps_to_month_end():
    s = date(2026, 1, 31)
    assert due_date(s, "monthly", 1) == date(2026, 2, 28)
    assert count_due(s, "monthly", date(2026, 2, 27)) == 1
    assert count_due(s, "monthly", date(2026, 2, 28)) == 2
    assert count_due(s, "fortnightly", s + timedelta(days=14)) == 2


def test_no_schedule_no_status():
    assert schedule_status(None, "weekly", 280, 0) is None
    assert schedule_status(START, None, 280, 0) is None


def test_ongoing_rent_end_to_end(logged_in_client, app):
    start = (date.today() - timedelta(days=21)).isoformat()  # 4 weeks due
    logged_in_client.post("/", data={
        "borrower": "Ankit", "date_borrowed": start, "loan_type": "lending",
        "wording": "rent", "ongoing": "1", "repayment_amount": "280",
        "repayment_frequency": "weekly", "schedule_start": start,
    })
    conn = sqlite3.connect(app.config["DATABASE"])
    loan_id, ongoing, wording = conn.execute("SELECT id, ongoing, wording FROM loans").fetchone()
    conn.close()
    assert ongoing == 1 and wording == "rent"

    logged_in_client.post(f"/repay/{loan_id}", data={
        "repayment_amount": "900", "payment_date": start, "payment_note": "Cash"})

    dash = logged_in_client.get("/").data.decode()
    assert "Due so far" in dash and "$1120.00" in dash
    assert "$220.00 behind" in dash and "🔁 Rent" in dash

    page = logged_in_client.get(f"/loan/{loan_id}/transactions").data.decode()
    assert "Rent Details" in page and "Tenant:" in page and "Cash" in page

    portal = logged_in_client.get(f"/borrower/{borrower_token_for(app, loan_id)}").data.decode()
    assert "Your rent, Ankit" in portal and "$220.00 behind" in portal
    assert "Original Loan" not in portal

    # Edit keeps it ongoing and lets the start move
    resp = logged_in_client.get(f"/edit/{loan_id}").data.decode()
    assert 'id="kind_recurring" checked' in resp


def test_existing_loan_with_schedule_start_shows_status(logged_in_client, app):
    start = (date.today() - timedelta(days=7)).isoformat()  # 2 weeks due
    logged_in_client.post("/", data={
        "borrower": "Cass", "amount": "1000", "date_borrowed": start, "loan_type": "lending",
        "repayment_amount": "70", "repayment_frequency": "weekly", "schedule_start": start})
    dash = logged_in_client.get("/").data.decode()
    assert "$140.00 behind" in dash and "Original" in dash


def test_ledger_running_balance():
    from services.schedule import build_ledger, loan_schedule
    row = {"schedule_start": "2026-08-17", "ongoing": 1, "wording": "rent"}
    fields = {"repayment_amount": 280.0, "repayment_frequency": "weekly"}
    pays = [(1, "2026-08-14", "Rent", 1120.0), (2, "2026-09-15", "Cash", 1120.0),
            (3, "2026-10-12", "Cash", 1100.0), (4, "2026-11-18", "Cash", 900.0)]
    today = date(2026, 11, 30)
    sched = loan_schedule(row, fields, 4240.0, today=today)
    led = build_ledger(sched, pays, today=today)
    assert len(led) == 20
    assert led[0]["paid"] == 1120 and led[0]["balance"] == -1120
    assert led[1]["description"] == "Rent 17 Aug – 23 Aug 2026" and led[1]["balance"] == -840
    assert led[-1]["balance"] == 240


def test_ledger_on_portal_and_details(logged_in_client, app):
    start = (date.today() - timedelta(days=7)).isoformat()
    logged_in_client.post("/", data={
        "borrower": "Ankit", "date_borrowed": start, "loan_type": "lending", "wording": "rent",
        "ongoing": "1", "repayment_amount": "280", "repayment_frequency": "weekly", "schedule_start": start})
    conn = sqlite3.connect(app.config["DATABASE"])
    loan_id, = conn.execute("SELECT id FROM loans").fetchone()
    conn.close()
    logged_in_client.post(f"/repay/{loan_id}", data={"repayment_amount": "300", "payment_date": start})
    portal = logged_in_client.get(f"/borrower/{borrower_token_for(app, loan_id)}").data.decode()
    assert "Statement" in portal and "$260.00 owing" in portal and "$20.00 owing" not in portal
    page = logged_in_client.get(f"/loan/{loan_id}/transactions").data.decode()
    assert "Statement" in page and "$260.00 owing" in page


def test_loan_ledger_on_portal(logged_in_client, app):
    logged_in_client.post("/", data={
        "borrower": "Sam", "amount": "1000", "date_borrowed": "2026-10-01", "loan_type": "lending"})
    conn = sqlite3.connect(app.config["DATABASE"])
    loan_id, = conn.execute("SELECT id FROM loans").fetchone()
    conn.close()
    logged_in_client.post(f"/repay/{loan_id}", data={"repayment_amount": "300", "payment_date": "2026-10-15"})
    logged_in_client.post(f"/repay/{loan_id}", data={"repayment_amount": "200", "payment_date": "2026-11-01"})
    portal = logged_in_client.get(f"/borrower/{borrower_token_for(app, loan_id)}").data.decode()
    assert "Statement" in portal and "Amount borrowed" in portal and "Remaining" in portal
    assert "$700.00" in portal and "$500.00" in portal and "Payment History" not in portal


def test_ongoing_end_stops_charges():
    from services.schedule import build_ledger, loan_schedule
    row = {"schedule_start": "2026-08-17", "schedule_end": "2026-12-06", "ongoing": 1, "wording": "rent"}
    fields = {"repayment_amount": 280.0, "repayment_frequency": "weekly"}
    today = date(2026, 12, 20)
    sched = loan_schedule(row, fields, 4240.0, today=today)
    assert sched["ended"] and sched["status"]["state"] == "ended"
    assert sched["total"] == 16 * 280  # 17 Aug .. week starting 30 Nov
    assert sched["status"]["next_due"] is None
    led = build_ledger(sched, [(1, "2026-08-14", "Rent", 4240.0)], today=today)
    assert led[-1]["description"] == "Rent 30 Nov – 6 Dec 2026"
    # before the last day it's still running, with no due date past the end
    mid = loan_schedule(row, fields, 4240.0, today=date(2026, 12, 3))
    assert not mid["ended"] and mid["total"] == 16 * 280


def test_edit_saves_last_day(logged_in_client, app):
    start = "2026-08-17"
    logged_in_client.post("/", data={
        "borrower": "Ankit", "date_borrowed": start, "loan_type": "lending", "wording": "rent",
        "ongoing": "1", "repayment_amount": "280", "repayment_frequency": "weekly", "schedule_start": start})
    conn = sqlite3.connect(app.config["DATABASE"])
    loan_id, = conn.execute("SELECT id FROM loans").fetchone()
    conn.close()
    logged_in_client.post(f"/edit/{loan_id}", data={
        "borrower": "Ankit", "date_borrowed": start, "wording": "rent", "ongoing": "1",
        "repayment_amount": "280", "repayment_frequency": "weekly",
        "schedule_start": start, "schedule_end": "2026-12-06"})
    dash = logged_in_client.get("/").data.decode()
    assert "Ended" in dash and "$4480.00 still owing" in dash and "Total due" in dash


def test_settled_tucked_away(logged_in_client, app):
    logged_in_client.post("/", data={"borrower": "Paid Pete", "amount": "100", "date_borrowed": "2026-10-01", "loan_type": "lending"})
    logged_in_client.post("/", data={"borrower": "Open Olive", "amount": "100", "date_borrowed": "2026-10-01", "loan_type": "lending"})
    conn = sqlite3.connect(app.config["DATABASE"])
    pete, = conn.execute("SELECT id FROM loans ORDER BY id LIMIT 1").fetchone()
    conn.close()
    logged_in_client.post(f"/repay/{pete}", data={"repayment_amount": "100", "payment_date": "2026-10-15"})
    dash = logged_in_client.get("/").data.decode()
    assert "Settled (1)" in dash
    assert dash.index("Open Olive") < dash.index("Settled (1)") < dash.index("Paid Pete")


def test_lender_gets_back_link_on_borrower_view(logged_in_client, app, client):
    logged_in_client.post("/", data={"borrower": "Sam", "amount": "100", "date_borrowed": "2026-10-01", "loan_type": "lending"})
    conn = sqlite3.connect(app.config["DATABASE"])
    loan_id, = conn.execute("SELECT id FROM loans").fetchone()
    conn.close()
    url = f"/borrower/{borrower_token_for(app, loan_id)}"
    assert "Back to this loan" in logged_in_client.get(url).data.decode()
    with app.test_client() as stranger:
        assert "Back to this loan" not in stranger.get(url).data.decode()
