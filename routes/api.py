"""
Machine API: record repayments from outside (e.g. a bank-watching script).

Off unless the server's .env sets both:
  API_KEY      the secret callers send in the X-API-Key header
  API_USER_ID  the user the key acts as; it can only touch that user's loans

POST /api/loans/<loan_id>/payments
  {"source_txn_id": "...", "date": "YYYY-MM-DD", "description": "...", "amount": 200.0}

Records the payment once per source_txn_id.

GET /api/up-links
  Read-only: every bank transaction (by its Up id) the key's user has tied to
  a loan -- the borrower's share of a cost the lender paid (loan_charges) and
  repayments (applied_transactions with a real bank id). Money uses it so a
  borrower's share isn't counted as the lender's own cost of living. The
  borrower's name is included only where the lender switched on automatic
  emails (the server holds that loan's key); otherwise it is null.
  "loans" lists each loan's totals (amount, paid, remaining; amount null
  without the key) and the URL of its page.
 If the lender has switched on
automatic emails for the loan (loans.dek_server_wrapped) and the borrower has
an email and hasn't turned notifications off, the borrower gets the usual
payment email with their balance and link.
"""
import hmac
import os
import sqlite3
from datetime import date

from flask import Blueprint, jsonify, request, current_app

from helpers.db import get_db_path

api_bp = Blueprint("api", __name__)


def _api_user_id():
    """The user the presented key acts as, or None."""
    key, user_id = os.getenv("API_KEY"), os.getenv("API_USER_ID")
    sent = request.headers.get("X-API-Key", "")
    if not key or not user_id or not sent:
        return None
    if not hmac.compare_digest(sent.encode(), key.encode()):
        return None
    try:
        return int(user_id)
    except ValueError:
        current_app.logger.error("API_USER_ID is not a number; API disabled")
        return None


def _send_email(conn, loan_id, user_id, payment):
    """Email the borrower if the loan is opted in. Returns True if sent."""
    from services.encryption import unwrap_dek_for_server, create_token_from_dek
    from services.loans import decrypt_loan_row, has_feature, lender_name_for
    from services.email_sender import send_payment_notification_email

    row = conn.execute("""
        SELECT l.*, (SELECT COALESCE(SUM(amount), 0) FROM applied_transactions
                     WHERE loan_id = l.id) AS repaid
        FROM loans l WHERE l.id = ?
    """, (loan_id,)).fetchone()
    if not row["dek_server_wrapped"] or not row["borrower_notifications_enabled"]:
        return False
    if row["ongoing"]:
        # The email is worded for a loan with a total ("Original Loan",
        # "paid off!"), which reads wrong for rent: no email for these yet.
        return False
    if not has_feature(user_id, "email_notifications"):
        return False
    dek = unwrap_dek_for_server(row["dek_server_wrapped"])
    fields = decrypt_loan_row(row, dek)
    if not fields["borrower_email"]:
        return False

    lender = conn.execute("SELECT name, email FROM users WHERE id = ?", (user_id,)).fetchone()
    amount = fields["amount"] or 0.0
    ok, message = send_payment_notification_email(
        to_email=fields["borrower_email"],
        borrower_name=fields["borrower"],
        portal_link=f"{current_app.config['APP_URL']}/borrower/{create_token_from_dek(dek)}",
        lender_name=lender_name_for(fields, lender["name"] if lender else None,
                                    lender["email"] if lender else None),
        payment_amount=payment["amount"],
        payment_date=payment["date"],
        payment_description=payment["description"],
        new_balance=amount - row["repaid"],
        original_amount=amount,
    )
    if not ok:
        current_app.logger.warning("API payment email for loan %s failed: %s", loan_id, message)
    return ok


@api_bp.route("/api/loans/<int:loan_id>/payments", methods=["POST"])
def record_payment(loan_id):
    user_id = _api_user_id()
    if user_id is None:
        return jsonify({"error": "unauthorised"}), 401

    data = request.get_json(silent=True) or {}
    try:
        payment = {
            "source_txn_id": str(data["source_txn_id"]).strip(),
            "date": date.fromisoformat(str(data["date"])[:10]).isoformat(),
            "description": str(data.get("description") or "Payment")[:200],
            "amount": round(float(data["amount"]), 2),
        }
    except (KeyError, TypeError, ValueError):
        return jsonify({"error": "need source_txn_id, date (YYYY-MM-DD) and amount"}), 400
    if not payment["source_txn_id"] or payment["amount"] <= 0:
        return jsonify({"error": "need source_txn_id and a positive amount"}), 400

    conn = sqlite3.connect(get_db_path())
    conn.row_factory = sqlite3.Row
    try:
        if not conn.execute("SELECT 1 FROM loans WHERE id = ? AND user_id = ?",
                            (loan_id, user_id)).fetchone():
            return jsonify({"error": "loan not found"}), 404
        # A payment the lender removed from this loan stays removed (same rule
        # as the Up sync in services/charges.apply_payments).
        if conn.execute("""SELECT 1 FROM rejected_matches
                           WHERE loan_id = ? AND date = ? AND description = ? AND amount = ?""",
                        (loan_id, payment["date"], payment["description"],
                         payment["amount"])).fetchone():
            return jsonify({"recorded": False, "reason": "removed by lender"}), 200
        # The unique (loan_id, source_txn_id) index makes this safe against retries
        cur = conn.execute("""INSERT OR IGNORE INTO applied_transactions
                                  (date, description, amount, loan_id, source_txn_id)
                              VALUES (?, ?, ?, ?, ?)""",
                           (payment["date"], payment["description"], payment["amount"],
                            loan_id, payment["source_txn_id"]))
        conn.commit()
        if cur.rowcount == 0:
            return jsonify({"recorded": False, "reason": "already recorded"}), 200

        try:
            emailed = _send_email(conn, loan_id, user_id, payment)
        except Exception:
            current_app.logger.exception("API payment email for loan %s failed", loan_id)
            emailed = False
        return jsonify({"recorded": True, "emailed": emailed}), 201
    finally:
        conn.close()


def _loan_fields(conn, user_id):
    """Borrower name and amount lent, for loans whose key the server holds."""
    from services.encryption import unwrap_dek_for_server
    from services.loans import decrypt_loan_row

    out = {}
    for row in conn.execute("""SELECT id, borrower_encrypted, amount_encrypted, dek_server_wrapped
                               FROM loans WHERE user_id = ?""", (user_id,)):
        fields = {}
        if row["dek_server_wrapped"]:
            try:
                fields = decrypt_loan_row(row, unwrap_dek_for_server(row["dek_server_wrapped"]))
            except Exception:
                current_app.logger.warning("Couldn't read loan %s", row["id"])
        out[row["id"]] = fields
    return out


@api_bp.route("/api/up-links", methods=["GET"])
def up_links():
    user_id = _api_user_id()
    if user_id is None:
        return jsonify({"error": "unauthorised"}), 401
    conn = sqlite3.connect(get_db_path())
    conn.row_factory = sqlite3.Row
    try:
        loans = {r["id"]: r for r in conn.execute(
            "SELECT id, loan_type, ongoing FROM loans WHERE user_id = ?", (user_id,))}
        fields = _loan_fields(conn, user_id)
        names = {i: f.get("borrower") for i, f in fields.items()}

        def loan_info(loan_id):
            loan = loans[loan_id]
            return {"loan_id": loan_id, "loan_type": loan["loan_type"],
                    "ongoing": bool(loan["ongoing"]), "borrower": names.get(loan_id)}

        ids = tuple(loans) or (0,)
        marks = ",".join("?" * len(ids))
        # Hand-entered charges (manual:...) and bookkeeping lines (writeoff:,
        # rollover:) have no bank transaction behind them.
        charges = [
            {**loan_info(r["loan_id"]), "source_txn_id": r["source_txn_id"], "date": r["date"],
             "share_amount": r["share_amount"], "full_amount": r["full_amount"], "tag": r["tag"]}
            for r in conn.execute(f"""SELECT loan_id, source_txn_id, date, share_amount,
                                             full_amount, tag
                                      FROM loan_charges WHERE loan_id IN ({marks})
                                        AND source_txn_id NOT LIKE 'manual:%'""", ids)
        ]
        payments = [
            {**loan_info(r["loan_id"]), "source_txn_id": r["source_txn_id"], "date": r["date"],
             "amount": r["amount"]}
            for r in conn.execute(f"""SELECT loan_id, source_txn_id, date, amount
                                      FROM applied_transactions WHERE loan_id IN ({marks})
                                        AND source_txn_id IS NOT NULL AND source_txn_id != ''
                                        AND source_txn_id NOT LIKE 'writeoff:%'
                                        AND source_txn_id NOT LIKE 'rollover:%'
                                        AND source_txn_id NOT LIKE 'manual:%'""", ids)
        ]
        # Each loan's totals and its page, so Money can say "$1,400 of $3,000
        # paid back" on a repayment. Amount is None where the server has no key.
        paid = dict(conn.execute(f"""SELECT loan_id, COALESCE(SUM(amount), 0)
                                     FROM applied_transactions WHERE loan_id IN ({marks})
                                     GROUP BY loan_id""", ids).fetchall())
        summaries = []
        for loan_id in loans:
            amount = fields[loan_id].get("amount")
            done = round(paid.get(loan_id, 0) or 0, 2)
            summaries.append({
                **loan_info(loan_id),
                "amount": amount,
                "paid": done,
                "remaining": round(amount - done, 2) if amount is not None else None,
                "url": f"{request.host_url.rstrip('/')}/loan/{loan_id}/transactions",
            })
        return jsonify({"charges": charges, "payments": payments, "loans": summaries})
    finally:
        conn.close()
