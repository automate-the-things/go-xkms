# Development Documentation

> **Status: REFERENCE** · Last verified: 2026-12-27
> Scope: index of the contributor-facing development documents in this folder.

This directory contains development-focused documentation for contributors and maintainers.

## Available Documents

- [errors.md](errors.md) - Typed-error conventions (`pkg/errs` types, sentinels, sentinel-preservation rule)
- [lint-gates.md](lint-gates.md) - What CI's Lint, Lint Gates and Static Analysis jobs enforce (gofmt, go vet, golangci-lint, secure-analyzer and more) and the local Make target for each

## For Other Documentation

- **Architecture**: See [docs/architecture/](../architecture/)
- **Usage Guides**: See [go-xkey/docs/usage/](https://github.com/automate-the-things/go-xkey/tree/main/docs/usage)
- **Backend Guides**: See [docs/crypto-backends/](../crypto-backends/)
- **Testing**: See [docs/testing/](../testing/)
- **Configuration**: See [docs/configuration/](../configuration/)
- **Deployment**: See [docs/deployment/](../deployment/)

## Contributing

When adding development documentation:
1. Use clear, descriptive file names (lowercase with hyphens)
2. Include status and priority information
3. Link to related code or issues
4. Keep documentation concise and actionable
