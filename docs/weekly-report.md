# Weekly email report

Every Monday, each person who can sign in to a tenant gets a short email about the week just ended.
For example:

> Your decoys were touched 12 times last week, **3 of them critical**. That is 5 more than the week
> before.

Under that it shows:
* **The figures:** touches compared with the week before, critical ones, different addresses, and
  how many of the active decoys were touched.
* **Who came most:** the top five addresses, with the country and network when
  [IP details](ip-enrichment.md) are loaded.
* **Which bait they took:** the top five decoys, by label and type.
* **Worth checking:** alerts that could not be delivered that week, or a tenant with no alert
  destination.

A quiet week says so ("Nothing touched your decoys last week. All 9 decoys are still in place and
watching"), because knowing nothing happened is worth something too.

The email has a plain-text part and a simple HTML part. It never contains a decoy's value, a request
path, headers or anything else an attacker sent beyond their address.

## When and to whom

* **When:** Mondays at `WEEKLY_REPORT_HOUR_UTC` (default 7, i.e. 07:00 UTC), for Monday 00:00 to
  Monday 00:00 UTC.
* **Who:** every active tenant admin and tenant user who has not turned it off. System administrators
  have no tenant and get none.
* **Turning it off:** each person can do so under **Account › Weekly report** (audited as
  `WEEKLY_REPORT_PREFERENCE_CHANGED`). The same section previews last week's report, and shows
  admins the last twelve sends.
* **Requirements:** it is sent by the alert worker through the operator's SMTP relay, so `SMTP_HOST`
  must be set (see [alerting](alerting-and-outbox.md)). Without it nothing is sent, but the preview
  still works.
* **Switching it off for the whole installation:** set `WEEKLY_REPORT_ENABLED=false` (Helm
  `weeklyReport.enabled: false`).

## Reliability

* **Exactly once:** before anything is sent, the worker creates one `weekly_reports` row per tenant
  and week. The row is unique, and rows are claimed with a lease, so several workers never send the
  same report twice.
* **Retries:** a failed send is retried with backoff, up to five attempts. A refusal by the mail
  relay (5xx) is final.
* **Late reports:** a report not sent within three days of its week ending is marked "not sent in
  time" rather than arriving late. After an outage, only the latest week is prepared; nothing is
  backfilled.
* **Built at send time:** the report is built from the events when it is sent and is not stored.
  The row records only the status, the number of recipients, the attempts and the last error.

## API

* `GET /api/v1/reports/weekly/preview[?week_start=YYYY-MM-DD]`: the subject, text and HTML for your
  tenant. `week_start` must be a Monday; the default is the last full week.
* `GET` and `PUT /api/v1/reports/weekly/subscription` with `{"enabled": true|false}`: your own
  subscription.
* `GET /api/v1/reports/weekly/history`: the last twelve weeks for your tenant (admins only).
