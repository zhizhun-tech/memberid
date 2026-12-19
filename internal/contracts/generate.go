package contracts

// Keep the Go clients buildable without Node or a checked-in generated tree.
//go:generate -command generate-api go tool oapi-codegen -config ../../contracts/codegen.yaml
//go:generate generate-api -package management -o generated/management/api.gen.go management.json
//go:generate generate-api -package bff -o generated/bff/api.gen.go bff.json
//go:generate generate-api -package scim -o generated/scim/api.gen.go scim.json
//go:generate generate-api -package grants -o generated/grants/api.gen.go ../../contracts/grants.json
