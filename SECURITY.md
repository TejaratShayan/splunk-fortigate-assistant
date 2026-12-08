# Security policy

Please report vulnerabilities privately through GitHub's **Report a vulnerability** (Security → Advisories) on this
repository. Do not open a public issue. Include the version or commit, the configuration involved (without secrets)
and steps to reproduce.

Areas of particular interest:

- any input that changes the scope of a search, reaches the SIEM outside the fixed templates, or passes the SPL guard
  with a write command, macro, subsearch or time modifier;
- any way for model output to influence the SPL beyond choosing one of the five report names;
- secrets exposed through the API or the browser.

The app is meant to run behind an authenticating reverse proxy on an internal network, with a Splunk role that can
only search FortiGate traffic. Reports that require removing those deployment assumptions are still welcome, but
will be treated as hardening.
