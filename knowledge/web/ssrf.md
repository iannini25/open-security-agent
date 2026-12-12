---
id: "web-ssrf"
domain: "web"
title: "Server-side request forgery (SSRF) and outbound policy"
source_url: "https://cwe.mitre.org/data/definitions/918.html"
source_version: "CWE 5.0"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-918"]
owasp_ids: ["A01:2025"]
asvs_chapters: ["V1"]
attack_ids: ["T1190"]
related_ids: ["networking-dns-segmentation"]
sha256: "c19776a4b7dd81de77c15a9534ccdfbbee3731b64397f2df107dcc0aa1e75e6c"
---
# Server-side request forgery (SSRF) and outbound policy

## Control objective

Server-side request forgery (SSRF) arises when a caller influences a destination reached with server-side network authority. Inventory URL previewers, webhook verification, importers, image processors, and downstream redirect handling.

## Defensive pattern

Prefer a server-side destination registry keyed by a tenant-authorized identifier. When arbitrary external URLs are necessary, centralize allowlist, scheme, redirect, resolution, and address checks in an outbound service. Enforce egress independently of the URL parser. Preserve the same destination decision through connection establishment and every redirect.

## Vulnerable and fixed examples

Python, with any destination the caller names fetched and then checked before the request:

```python
# Vulnerable: the caller chooses the destination, private networks included
return requests.get(request.args["url"], timeout=5).text
```

```python
# Fixed: the name is resolved and the address must be public
host = urlsplit(request.args["url"]).hostname
address = ipaddress.ip_address(socket.getaddrinfo(host, 443)[0][4][0])
if not address.is_global:
    raise ValueError("destination refused")
return requests.get(request.args["url"], timeout=5).text
```

JavaScript, with an allowlist over the resolved address:

```js
// Vulnerable: the caller picks the destination
const body = await (await fetch(req.query.url)).text();
```

```js
// Fixed: an allowlisted host that resolves to a public address
const { hostname } = new URL(req.query.url);
if (!ALLOWED.has(hostname)) throw new Error("destination refused");
const { address } = await dns.promises.lookup(hostname);
if (isPrivate(address)) throw new Error("destination refused");
```

## Verification

Use a fake resolver and an instrumented transport with a small allowlist. Assert that unknown destinations and denied redirect decisions never reach the transport. Confirm that the authorized synthetic endpoint works. Record the policy result and the transport call count. Cluster and cloud egress enforcement need separate evidence.

## Primary reference

- [MITRE CWE-918](https://cwe.mitre.org/data/definitions/918.html)
