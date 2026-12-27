# Security policy

## What to report privately

- **A missed access change:** `trafficlight diff` says "no divergences", and
  lists nothing under **Not verified**, for an edit that changes who can reach
  something. People rely on that answer before they deploy, so we treat a wrong
  one as a security problem.
- A config, manifest or request that makes Trafficlight run code, write files
  or read files it should not.
- A problem in the GitHub Action, such as script injection.

Other wrong results are ordinary bugs. Please open an issue for those.

## How to report

Email **romatrixlabs@gmail.com** with "Trafficlight security" in the subject.
Include the version, the smallest configs that show the problem, and what
nginx really does. Remove secrets and internal hostnames first.

Please do not open a public issue until a fix is released. We are a small team
and will reply as soon as we can. We will tell you when it is fixed, and credit
you in the changelog if you would like that.

## Supported versions

Only the latest release gets fixes. Versions before 0.2.3 can miss real routing
changes and have been yanked from PyPI.
