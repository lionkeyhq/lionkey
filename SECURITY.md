# Security Policy

LionKey handles credentials, so we take vulnerability reports seriously —
including reports that our security claims are wrong.

## Reporting a vulnerability

Please report privately, not in a public issue:

- Email: **dev@lionkey.com.tw** with subject `[security] <summary>`, or
- Use GitHub's private vulnerability reporting on this repository, if enabled.

Include: affected component and version, reproduction steps or a proof of
concept, and the impact you believe it has. Please do not include real
credentials in your report; use throwaway test keys.

## What to expect

LionKey is maintained by a small team. Honest commitments:

- Acknowledgement within **3 business days**.
- An initial assessment (confirmed / not a vulnerability / need more info)
  within **10 business days**.
- For confirmed issues: a fix or mitigation plan shared with the reporter
  before public disclosure, coordinated on a timeline proportionate to
  severity. We aim for disclosure within 90 days of the report.

We will credit reporters in the release notes unless you ask us not to.

## Supported versions

Only the latest release line receives security fixes. There is no LTS branch
at this stage.

## Scope notes

- The v1 trust boundary trusts same-host root (see README "Security
  model"). "Root on the vault host can read decrypted values" is a known,
  documented limitation, not a vulnerability — but if you find a way for a
  *non-root* agent process to extract raw values, that is exactly what we
  want to hear about.
- The hosted control plane is out of scope for this repository; reports
  about it are still welcome at the same address.
