"""Borrower links are stored only as fingerprints; secrets in the login
cookie are encrypted; the payments API records once and emails opted-in loans."""
import base64
import json
import sqlite3
import zlib

import pytest
from conftest import borrower_token_for


def _make_loan(client, app, borrower="Sabri"):
    client.post("/", data={"borrower": borrower, "amount": "1000", "date_borrowed": "2026-01-01",
                           "loan_type": "lending"})
    conn = sqlite3.connect(app.config["DATABASE"])
    loan_id, = conn.execute("SELECT id FROM loans ORDER BY id DESC LIMIT 1").fetchone()
    conn.close()
    return loan_id


def _cookie_payload(client):
    raw = client.get_cookie("session").value
    data = raw.split(".")[1] if not raw.startswith(".") else raw.split(".")[1]
    data += "=" * (-len(data) % 4)
    blob = base64.urlsafe_b64decode(data)
    if raw.startswith("."):
        blob = zlib.decompress(blob)
    return blob.decode()


def test_database_holds_no_usable_borrower_link(logged_in_client, app):
    loan_id = _make_loan(logged_in_client, app)
    token = borrower_token_for(app, loan_id)
    conn = sqlite3.connect(app.config["DATABASE"])
    row = conn.execute("SELECT borrower_access_token, borrower_token_hash FROM loans WHERE id = ?",
                       (loan_id,)).fetchone()
    dump = "\n".join(conn.iterdump())
    conn.close()
    assert row[0] is None and row[1] and row[1] != token
    assert token not in dump


def test_borrower_link_still_opens_and_bad_link_does_not(logged_in_client, client, app):
    loan_id = _make_loan(logged_in_client, app)
    token = borrower_token_for(app, loan_id)
    assert b"Sabri" in logged_in_client.get(f"/borrower/{token}").data
    assert logged_in_client.get(f"/borrower/{token[:-2]}xx").status_code == 404


def test_migration_v39_fingerprints_existing_links(app):
    from services.migrations import migrate_v39_borrower_token_fingerprints
    from services.encryption import hash_borrower_token
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.execute("INSERT INTO loans (date_borrowed, borrower_access_token) VALUES ('2026-01-01', 'tok-abc')")
    migrate_v39_borrower_token_fingerprints(conn)
    row = conn.execute("SELECT borrower_access_token, borrower_token_hash FROM loans "
                       "WHERE borrower_token_hash = ?", (hash_borrower_token("tok-abc"),)).fetchone()
    conn.close()
    assert row == (None, hash_borrower_token("tok-abc"))


def test_password_is_not_readable_in_login_cookie(client, app):
    with client.session_transaction() as sess:
        sess["user_id"] = 1
    with app.test_request_context():
        from flask import session
        from helpers.session_helpers import set_session_password, get_user_password_from_session
        set_session_password("hunter2-secret")
        assert "user_password" not in session
        assert "hunter2-secret" not in json.dumps(dict(session))
        assert get_user_password_from_session() == "hunter2-secret"


def test_old_plain_session_password_is_upgraded(logged_in_client, app):
    # conftest logs in the old way (plain password in the session)
    logged_in_client.get("/")
    payload = _cookie_payload(logged_in_client)
    assert "testpassword123" not in payload
    assert "user_password_enc" in payload


@pytest.fixture
def api(monkeypatch):
    monkeypatch.setenv("API_KEY", "k-123")
    monkeypatch.setenv("API_USER_ID", "1")
    sent = []
    import services.email_sender as es
    monkeypatch.setattr(es, "send_payment_notification_email",
                        lambda **kw: (sent.append(kw), (True, "ok"))[1])
    return sent


def _pay(client, loan_id, txn="t1", amount=200, key="k-123"):
    return client.post(f"/api/loans/{loan_id}/payments", headers={"X-API-Key": key},
                       json={"source_txn_id": txn, "date": "2026-12-02",
                             "description": "GILLETT S", "amount": amount})


def _user_id(app):
    conn = sqlite3.connect(app.config["DATABASE"])
    uid, = conn.execute("SELECT id FROM users WHERE email = 'test@example.com'").fetchone()
    conn.close()
    return uid


def test_api_needs_the_key(logged_in_client, client, app, api):
    loan_id = _make_loan(logged_in_client, app)
    assert _pay(client, loan_id, key="wrong").status_code == 401


def test_api_records_once_and_emails_only_when_opted_in(logged_in_client, client, app, api, monkeypatch):
    monkeypatch.setenv("API_USER_ID", str(_user_id(app)))
    loan_id = _make_loan(logged_in_client, app)

    r = _pay(client, loan_id, "t1")
    assert r.status_code == 201 and r.json == {"recorded": True, "emailed": False}
    assert _pay(client, loan_id, "t1").json["recorded"] is False

    # Lender opts in on the edit page; borrower has an email
    logged_in_client.post(f"/edit/{loan_id}", data={"borrower": "Sabri", "amount": "1000",
                                                    "date_borrowed": "2026-01-01", "auto_emails": "1"})
    from services.encryption import encrypt_field, unwrap_dek_for_server
    conn = sqlite3.connect(app.config["DATABASE"])
    wrapped, = conn.execute("SELECT dek_server_wrapped FROM loans WHERE id = ?", (loan_id,)).fetchone()
    with app.app_context():
        dek = unwrap_dek_for_server(wrapped)
    conn.execute("UPDATE loans SET borrower_email_encrypted = ? WHERE id = ?",
                 (encrypt_field("sabri@example.com", dek), loan_id))
    conn.commit()
    conn.close()

    r = _pay(client, loan_id, "t2")
    assert r.json == {"recorded": True, "emailed": True}
    mail = api[-1]
    assert mail["to_email"] == "sabri@example.com"
    assert mail["new_balance"] == 600 and mail["original_amount"] == 1000
    assert mail["portal_link"].endswith(borrower_token_for(app, loan_id))

    # Opting out removes the server copy of the key
    logged_in_client.post(f"/edit/{loan_id}", data={"borrower": "Sabri", "amount": "1000",
                                                    "date_borrowed": "2026-01-01"})
    conn = sqlite3.connect(app.config["DATABASE"])
    assert conn.execute("SELECT dek_server_wrapped FROM loans WHERE id = ?", (loan_id,)).fetchone()[0] is None
    conn.close()


def test_api_cannot_touch_another_users_loan(logged_in_client, client, app, api, monkeypatch):
    monkeypatch.setenv("API_USER_ID", str(_user_id(app) + 999))
    loan_id = _make_loan(logged_in_client, app)
    assert _pay(client, loan_id).status_code == 404


def test_api_retry_cannot_double_record(logged_in_client, client, app, api, monkeypatch):
    monkeypatch.setenv("API_USER_ID", str(_user_id(app)))
    loan_id = _make_loan(logged_in_client, app)
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.execute("INSERT INTO applied_transactions (date, description, amount, loan_id, source_txn_id) "
                 "VALUES ('2026-12-01', 'x', 200, ?, 'dup')", (loan_id,))
    conn.commit()
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("INSERT INTO applied_transactions (date, description, amount, loan_id, source_txn_id) "
                     "VALUES ('2026-12-01', 'x', 200, ?, 'dup')", (loan_id,))
    conn.close()
    assert _pay(client, loan_id, "dup").json["recorded"] is False


def test_bad_api_user_id_disables_api(logged_in_client, client, app, api, monkeypatch):
    monkeypatch.setenv("API_USER_ID", "abc")
    loan_id = _make_loan(logged_in_client, app)
    assert _pay(client, loan_id).status_code == 401


def test_dashboard_locks_pending_keys_with_password(logged_in_client, app):
    loan_id = _make_loan(logged_in_client, app)
    dek = borrower_token_for(app, loan_id).encode()
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.execute("UPDATE loans SET encrypted_dek = ? WHERE id = ?", ("MIGRATION_PENDING:" + dek.decode(), loan_id))
    conn.commit()
    assert b"Sabri" in logged_in_client.get("/").data
    stored, = conn.execute("SELECT encrypted_dek FROM loans WHERE id = ?", (loan_id,)).fetchone()
    conn.close()
    assert not stored.startswith("MIGRATION_PENDING:") and dek.decode() not in stored
    assert borrower_token_for(app, loan_id).encode() == dek


def test_payment_email_uses_the_loans_own_lender_name(logged_in_client, client, app, api, monkeypatch):
    monkeypatch.setenv("API_USER_ID", str(_user_id(app)))
    loan_id = _make_loan(logged_in_client, app)
    form = {"borrower": "Sabri", "amount": "1000", "date_borrowed": "2026-01-01", "auto_emails": "1",
            "borrower_email": "sabri@example.com"}
    logged_in_client.post(f"/edit/{loan_id}", data=form | {"lender_name": "Dad"})
    _pay(client, loan_id, "n1")
    assert api[-1]["lender_name"] == "Dad"
    assert b'value="Dad"' in logged_in_client.get(f"/edit/{loan_id}").data

    # Cleared: falls back to the account name
    logged_in_client.post(f"/edit/{loan_id}", data=form | {"lender_name": ""})
    _pay(client, loan_id, "n2")
    assert api[-1]["lender_name"] == "Test User"


def test_api_does_not_bring_back_a_removed_payment(logged_in_client, client, app, api, monkeypatch):
    monkeypatch.setenv("API_USER_ID", str(_user_id(app)))
    loan_id = _make_loan(logged_in_client, app)
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.execute("INSERT INTO rejected_matches (date, description, amount, loan_id) "
                 "VALUES ('2026-12-02', 'GILLETT S', 200, ?)", (loan_id,))
    conn.commit()
    conn.close()
    r = _pay(client, loan_id, "t9")
    assert r.status_code == 200 and r.json["recorded"] is False
    conn = sqlite3.connect(app.config["DATABASE"])
    assert conn.execute("SELECT COUNT(*) FROM applied_transactions WHERE loan_id = ?",
                        (loan_id,)).fetchone()[0] == 0
    conn.close()


def test_email_set_on_edit_page_is_used_by_send_invite(logged_in_client, app, monkeypatch):
    import services.email_sender as es
    sent = []
    monkeypatch.setattr(es, "send_borrower_invite_email", lambda **kw: sent.append(kw))
    loan_id = _make_loan(logged_in_client, app)

    logged_in_client.post(f"/edit/{loan_id}", data={"borrower": "Sabri", "amount": "1000",
                                                    "date_borrowed": "2026-01-01",
                                                    "borrower_email": "sabri@example.com"})
    assert b"sabri@example.com" in logged_in_client.get(f"/edit/{loan_id}").data
    page = logged_in_client.get(f"/loan/{loan_id}/send-invite").data
    assert b"will go to <strong>sabri@example.com" in page

    logged_in_client.post(f"/loan/{loan_id}/send-invite", data={})
    assert sent[-1]["to_email"] == "sabri@example.com"

    # Clearing it on the edit page removes it; send invite then asks for one and saves it
    logged_in_client.post(f"/edit/{loan_id}", data={"borrower": "Sabri", "amount": "1000",
                                                    "date_borrowed": "2026-01-01"})
    assert b'name="borrower_email"' in logged_in_client.get(f"/loan/{loan_id}/send-invite").data
    logged_in_client.post(f"/loan/{loan_id}/send-invite", data={"borrower_email": "new@example.com"})
    assert sent[-1]["to_email"] == "new@example.com"
    assert b"new@example.com" in logged_in_client.get(f"/edit/{loan_id}").data


def test_up_links_lists_shares_and_repayments(logged_in_client, client, app, api, monkeypatch):
    monkeypatch.setenv("API_USER_ID", str(_user_id(app)))
    loan_id = _make_loan(logged_in_client, app)
    assert client.get("/api/up-links", headers={"X-API-Key": "nope"}).status_code == 401
    _pay(client, loan_id, "up-pay-1")
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.execute("""INSERT INTO loan_charges (loan_id, source_txn_id, date, description,
                    full_amount, share_percent, share_amount, tag)
                    VALUES (?, 'up-charge-1', '2026-11-12', 'Diner', 24.38, 50, 12.19, 'Trip')""",
                 (loan_id,))
    conn.execute("""INSERT INTO loan_charges (loan_id, source_txn_id, date, description,
                    full_amount, share_percent, share_amount, tag)
                    VALUES (?, 'manual:abc', '2026-11-12', 'Hand entered', 5, 100, 5, '')""",
                 (loan_id,))
    conn.execute("INSERT INTO applied_transactions (date, description, amount, loan_id, source_txn_id) "
                 "VALUES ('2026-12-01', 'Written off', 50, ?, 'writeoff:9')", (loan_id,))
    conn.commit()
    conn.close()
    r = client.get("/api/up-links", headers={"X-API-Key": "k-123"})
    assert r.status_code == 200
    assert [c["source_txn_id"] for c in r.json["charges"]] == ["up-charge-1"]
    assert r.json["charges"][0]["share_amount"] == 12.19
    assert [p["source_txn_id"] for p in r.json["payments"]] == ["up-pay-1"]
    assert r.json["payments"][0]["loan_type"] == "lending"
    (loan,) = [x for x in r.json["loans"] if x["loan_id"] == loan_id]
    assert loan["paid"] == 250  # the $200 repayment and the $50 written off
    assert loan["url"].endswith(f"/loan/{loan_id}/transactions")
