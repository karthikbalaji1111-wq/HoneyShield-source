# Source address details (IP enrichment)

Every event and alert can say where its source address is:
* the country;
* the network (ASN) and who owns it;
* whether that network belongs to a hosting, cloud or VPN-infrastructure provider;
* whether the address is a Tor exit.

Addresses inside your own network, which Active Directory events usually come from, are marked as
private.

Lookups happen on your server, in reference data stored in your own database. No address is ever
sent to a third party to be looked up.

## Turning it on

Set `IP_ENRICHMENT_DOWNLOAD=true` in your env file (Helm: `ipEnrichment.download: true`) and restart.
The alert worker then downloads:
* DB-IP's free "IP to Country Lite" and "IP to ASN Lite" databases, from download.db-ip.com, once a
  month. They are about 9 MB compressed together.
* The Tor Project's exit list, from check.torproject.org, every six hours.

Each file is checked before it replaces the stored copy, and a failed download keeps the previous
copy. The worker already has outbound HTTPS for webhooks, so nothing else needs to change.

**Servers without internet access, or MaxMind data instead:** leave it off and load the files by
hand. The command reads `*country*.mmdb`, `*asn*.mmdb` (gzipped is fine) and `*tor*.txt`, so
MaxMind's GeoLite2-Country and GeoLite2-ASN files work too:

```
docker compose --env-file .env run --rm -v "$PWD/ipdata:/ipdata:ro" worker python -m app.workers.ip_intel_update --from-dir /ipdata
```

Here `ipdata` is a folder on the server that holds the files. On Kubernetes, run the same command
in a one-off pod that uses the worker's image and settings and mounts the files.

To fetch right away instead of waiting for the worker's hourly check:

```
docker compose --env-file .env exec worker python -m app.workers.ip_intel_update --once
```

The API and the worker pick up a new copy within five minutes. Each process keeps the data in
memory, about 20 MB.

## What you see

* **Console:** under the IP column, the event list shows the country, the ASN and *hosting* or
  *Tor*. The event detail shows the country, the network with its owner, and the data versions used.
* **API:** each event has `source_details`:
  * `scope`: `public`, `private`, `loopback`, `reserved`, or `unknown` (no address);
  * for a public address: `country_code`, `country`, `asn`, `as_org`, `hosting`, `tor`;
  * `data`: the versions used;
  * `attribution`: present when the data comes from DB-IP.
* **CSV export:** adds the columns `source_country`, `source_asn`, `source_network`,
  `source_hosting` and `source_tor`.
* **Alerts:**
  * The JSON webhook, Splunk and the PagerDuty details carry `source_details`.
  * Slack, email and the PagerDuty summary add one line, for example `US, AS15169 Google LLC,
    hosting provider`.
  * CEF adds `flexString1` (`sourceCountry`) and `flexString2` (`sourceNetwork`).
  * Sentinel adds the columns `SourceCountry`, `SourceAsn`, `SourceAsOrg`, `SourceHosting` and
    `SourceTor`. If you deployed the Sentinel template from 1.5.0, deploy it again to add them.

## What it means, and what it does not

* **Read when shown, not stored with the event.** Events are evidence and are never changed.
  Details are looked up when the event is shown, and when an alert is built moments after the
  event. They describe the address *now*, using the data versions shown: an address can change
  owner, and the Tor list changes every day.
* **Countries are where the network is registered or routed,** at country level. That is often not
  where the person is: VPNs, Tor and cloud servers hide it.
* **`hosting` is a hint, not a verdict.** It comes from a built-in list of large hosting, cloud and
  VPN-infrastructure networks (Amazon, Microsoft, Google, DigitalOcean, Hetzner, OVH, M247 and
  others), plus words like *hosting*, *cloud* or *server* in the network owner's name. Attackers
  commonly work from rented servers. Your own scanners and monitoring do too.
* **VPN detection** is limited to the VPN-infrastructure networks on that list. Consumer VPN
  addresses on other networks are not flagged.
* **Tor:** an address on the exit list is a Tor exit now. It may not have been one when the event
  happened.

## Licences

DB-IP's Lite databases are licensed under CC BY 4.0. HoneyShield shows "IP data by DB-IP" wherever
it shows details drawn from them. MaxMind GeoLite2 files have their own licence, which you accept
when you download them. The Tor exit list is public. The data is not part of HoneyShield and is
stored only in your database (table `ip_intel_datasets`, which holds reference data only).
