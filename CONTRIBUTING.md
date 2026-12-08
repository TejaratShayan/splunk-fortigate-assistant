# Contributing

Thanks for helping. A few rules keep the project safe and useful:

1. **Read-only stays read-only.** New reports are new fixed templates in `backend/app/spl.py`, covered by tests that
   run them through `guard()`. No free-form or model-written SPL.
2. **No real data.** Tests, fixtures, screenshots and examples use documentation addresses only
   (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) and made-up device names.
3. **Honest output.** Missing values stay unknown, counts are log events, and the UI never implies a successful login
   or a complete export.
4. Run the checks before opening a pull request:

   ```bash
   cd backend && pytest -q
   cd frontend && npm test && npm run build
   ```

Good first contributions: support for more FortiGate log types, an Elastic/OpenSearch backend, translations.
