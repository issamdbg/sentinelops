## Summary

<!-- What does this change and why? -->

## Type of change

- [ ] Bug fix
- [ ] Feature
- [ ] Security hardening
- [ ] Documentation / CI

## Security checklist

- [ ] No secrets, credentials or real customer data added
- [ ] Inputs validated with strict schemas; SQLAlchemy parameterised queries only
- [ ] Authorisation checked on every new route (`require_role`)
- [ ] Mutating actions write an audit event via `write_audit`
- [ ] New endpoints covered by tests (including negative/RBAC cases)
- [ ] Dependency and container changes reviewed for CVEs

## Verification

<!-- Commands run, e.g. `cd backend && pytest --cov=app`, `cd frontend && npm test && npm run build` -->
