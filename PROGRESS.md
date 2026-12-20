# Build progress

Checkpoint file, updated after each phase so work can resume after an interruption.

**To resume:** read this file and `docs/implementation-plan.md` (stack, algorithms, protocol
decisions), run `uv sync` then `uv run pytest -q`, and continue from the first unchecked item.

## Phases

- [x] Read Project.pdf, inspect folder (it contained only the PDF)
- [x] `docs/implementation-plan.md`, `docs/requirements-traceability.md` (all rows still "Planned")
- [x] `pyproject.toml`, `.gitignore`, `uv sync` works
- [x] Crypto core in `cipherlink/crypto_core/` (125 tests passing)
- [x] X.509 / CSR layer in `cipherlink/pki/` + tests (31 passing)
- [x] CA service in `cipherlink/ca/` (authority + HTTP API, 33 tests passing; status page HTML still to do with the GUI)
- [x] Messaging instance in `cipherlink/instance/` (identity, messaging, HTTP app; 73 in-process tests passing)
- [x] CLI `cipherlink/cli.py` (`setup`, `ca`, `instance <name>`, `demo tamper|restore <name>`)
- [x] Web GUI (instance/static, ca/static), verified in a real browser
- [x] Integration tests against real processes (16 passing; tests/test_integration.py). Env uses Python 3.15.0 via uv.
- [x] Manual end-to-end run in a browser: enroll, message both ways, expiry, auto + manual renewal, expired-peer rejection, tampered cert (found + fixed nondeterministic `demo tamper`, tests/test_cli.py added). Timings: ~26 ms/message, ~140 ms with new handshake; scripts/benchmark.py output in docs/benchmark-output.txt
- [x] Docs written: README.md, docs/architecture.md, cryptography.md, pki.md, api.md, demonstration.md
- [x] Docs validated by running their commands; traceability filled in with real test references
- [x] Final validation: 332 tests pass, ruff clean, Project.pdf hash unchanged. PROJECT COMPLETE; only the final report to the user remained.

## Notes

- Project.pdf SHA-256 at the start (must be unchanged at the end):
  `2b6d6fe2a0d99bf8f07eb15b30ee9f360157288c3ec75a0064b3fbd827d5bd9d`
- Default ports planned: CA 8000, ahmad 8001, martin 8002. Runtime state goes in `data/` (gitignored).
- Certificate validity must be configurable (short validity for the expiry/renewal demo).
- Not a git repository.

## Status at last checkpoint

- 332 tests (283 + 49 guard tests in tests/test_from_scratch.py), ruff clean. Servers stopped, `data/` removed (regenerate with `uv run cipherlink setup`).
- `.claude/launch.json` was added for browser previews (safe to delete).
- Remaining after docs: fill requirements-traceability.md with real implementation/test references and Done status, rerun full suite + ruff, verify Project.pdf hash, final report.

## UI redesign (instance + CA pages)
- Rewrote `cipherlink/instance/static/{index.html,style.css,app.js}` and `cipherlink/ca/static/index.html`. No backend, API, crypto or test changes.
- CA page is self-contained (inline CSS/JS copy of the tokens) because the CA has no static-file route.
- Verified in browser: desktop/phone widths (no horizontal scroll), draft/selection/focus survive polling, Enter/Shift+Enter, send success/error, CA down, peer down, expiry + renewal, CA history disclosure persistence. 332 tests pass, Ruff clean.

## Academic report (2026-12-20)
- Task: spec-compliant report -> output/pdf/CipherLink-Report.pdf; source in docs/report/. Do not modify implementation.
- Audit of code done; next: evidence (tests, capture run, screenshots), then write.
- Report DONE: output/pdf/CipherLink-Report.pdf (32 pages); rebuild with docs/report/build_report.py. Not committed.

## Rename to CipherLink (in progress)
- Slogan: "Secure Communication. Verified Identity." Rename package/CLI/GUI/docs/PDFs/slides/repo. Teammate names+IDs must stay out of the public repo.
