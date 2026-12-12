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
