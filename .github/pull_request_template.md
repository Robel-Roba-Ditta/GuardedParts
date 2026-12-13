## What changes and why

## Risk and rollback

## Security review (reviewer, not the author)

- [ ] New or changed routes declare who may call them
- [ ] Input is validated on the server; no string-built SQL
- [ ] No secrets, keys or personal data in code, logs or tests
- [ ] Sensitive actions are written to the audit log
- [ ] Errors shown to users reveal nothing internal
- [ ] New dependencies are needed, maintained and pinned
- [ ] Tests cover the failure cases
- [ ] Documentation and risk register updated if needed

Reviewer:                       Date:
