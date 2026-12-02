# Security Policy

## Reporting a vulnerability

Please report security issues privately via GitHub's **Security → Report a vulnerability** on this repository, or email the maintainers listed in `package.json`. Do not open a public issue for an unpatched vulnerability.

## Scope

The plugin handles host-level E2EE keys, per-session sharing and the WebUI proxy. Reports about key handling, TOFU approval, replay protection, session access control, URL normalization, or the WebUI tunnel are especially welcome. Credentials and private keys never leave the host. When the optional WebUI data-plane E2EE is enabled, the relay only forwards ciphertext for HTTP bodies and WebSocket messages; the initial HTML/JS/CSS and injected shim are still served by the relay and are not protected against an actively malicious relay.
