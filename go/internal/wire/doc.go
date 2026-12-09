// Package wire holds the /v0 models generated from publicapi/api/openapi.yaml; regenerate with task sdk:generate.
package wire

//go:generate go -C ../../../../publicapi tool oapi-codegen -config ../sdk/go/internal/wire/oapi-codegen.yaml -o ../sdk/go/internal/wire/models.gen.go api/openapi.yaml
