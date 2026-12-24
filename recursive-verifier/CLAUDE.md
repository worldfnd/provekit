# Go recursive verifier

- R1CS must match the WHIR proof being verified; PK/VK must be generated together.

## Build & Test

```bash
go build ./... && go test -v -cover ./...
```

## Conventions

- `gofmt`, `go vet`, `golangci-lint` must pass.
- `go mod tidy` must produce no diff.
