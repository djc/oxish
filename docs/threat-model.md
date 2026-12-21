# Threat model

## Adversaries

Remote, unauthenticated clients that can open TCP connections to the server from one or a few
source addresses. Because TCP requires a completed handshake, the source address of a connection
cannot be spoofed by an off-path attacker.

## Mitigated threats

- **Brute force**: a source that keeps failing to authenticate is refused once more than 15s of
  penalty time is outstanding, limiting it to about one connection (with a handful of
  authentication attempts) per 5s.
- **User name enumeration**: attempts for invalid users are penalized the same as failed attempts
  for valid users, so the penalty behavior does not reveal whether a user exists. The reason for a
  refusal is only logged, never sent to the client. Classifying a connection only records a value
  and does not change how the connection is handled, so it adds no timing differences.
- **Holding authentication slots**: clients that let the login grace time expire are penalized,
  and cannot evade a larger penalty for what they did before timing out.
- **Exploit attempts**: a panic while handling an unauthenticated connection, including one during
  signature verification, is penalized as a crash, which is active immediately, so attacks that
  need many attempts are slowed down considerably.
- **Scanning**: connections that never attempt authentication add a small penalty, so occasional
  scans and health checks are unaffected but sustained floods are not.
- **Memory exhaustion of the penalty state**: the number of tracked addresses is bounded per
  address family, and penalties are capped at 600s.

## Not mitigated

- **Distributed attacks**: an attacker controlling many addresses gets a separate budget for each
  of them. With enough addresses, it can also push other penalties out of a full table, because
  entries closest to expiry are dropped to make room. This requires more than 65,536 addresses
  that each have more penalty time outstanding than the penalties that are pushed out.
- **IPv6 address rotation**: addresses are penalized individually, so an attacker with an IPv6
  prefix (commonly at least a /64) can move to a new address for each connection. This matches
  OpenSSH's default `PerSourceNetBlockSize` of `32:128`.
- **Shared addresses**: clients behind the same NAT, carrier-grade NAT or proxy share a source
  address, so one misbehaving client can get all of them refused. A server behind a proxy or load
  balancer that does not pass on the client address will see every connection from the same
  source, and can be made unavailable by a single attacker. There is no list of exempt addresses,
  as penalties cannot be configured.
- **Concurrent connections**: penalties only affect new connections, so a client can still finish
  connections it opened before it was penalized (bounded by the limit on concurrent
  authentications).
- **Restarts**: penalties are kept in memory only, and are lost when the server restarts.
- **Authenticated users**: nothing that happens after authentication succeeds is penalized,
  including crashes of the session process.
