# LendifyMe

**URL:** https://lendifyme.com
**Repo:** github.com/dezgo/lendifyme
**Stack:** Flask, SQLite (encrypted fields), Gunicorn, Resend
**Hosting:** do-personal (DigitalOcean), `/var/www/lendifyme`; push to `main` auto-deploys

## What It Does

Tracks money lent, borrowed or owed on a schedule (loans, rent, regular payments). Each item has a
private borrower link showing a statement: what's been charged or borrowed, each payment, and the
balance after each. No outside users — used by Derek for family loans and a tenant's rent.

## Current State

Live, migration **v42** (2026-12-07): recurring items can end (Last Day), settled items sit in a
Settled section, dates follow the viewer's browser settings.

## To Do

- A recurring item that ends mid-week (or mid-fortnight/month) still charges the whole final period — no part-week charge.
- Automatic payment emails aren't sent for rent or other recurring items (the email wording assumes a loan).
- Gemma's loan (68) still has the stand-in email derekgg+gemma@gmail.com, so her payment emails come to Derek. Swap in her real address on the loan's Edit page.
- Sabri's loan (36) and Cass's loan (70) have no First Payment Due date, so they don't show on track / behind. Cass's should be 25 Nov 2026.
- lendifyme.com email security (DMARC) is on its loosest setting (`p=none`, since 2026-12-07). Check the Cloudflare DMARC reports, then tighten to `p=quarantine`.
- One open Sentry error on prod (issue 6V, a log-file permission problem).
