# Security Policy

## Supported Versions

Only the latest release receives security fixes.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Use [GitHub's private vulnerability reporting](https://github.com/partoska/liteblob-s3/security/advisories/new) to submit a report. You can expect:

- Acknowledgement within **168 hours**.
- A fix or mitigation plan within **90 days**, depending on severity.
- Credit in the release notes if you would like it.

## Scope

The plugin runs inside the LiteBlob server, holds the credentials of your
storage and reads what the storage service answers. Please report anything
that lets a LiteBlob client, the storage service or somebody on the network:

- learn the secret key or session token, for example from logs or error
  messages, or have them used for another server;
- read, write or delete keys outside the configured buckets and prefixes;
- get requests accepted without a valid TLS certificate at an `https://`
  endpoint;
- crash the server, read or write out of bounds, or make it use memory
  without limit, for example through a malformed XML answer;
- corrupt or lose objects, or have damaged data served as intact.

Also report a security problem in the libcurl that the Windows library
includes, if our latest release still has it.

Out of scope: `http://` endpoints, which are meant for trusted networks,
credentials given as options instead of environment variables, and
vulnerabilities in the storage service itself. Problems in LiteBlob belong
to [its own project](https://github.com/partoska/liteblob/security/policy).
