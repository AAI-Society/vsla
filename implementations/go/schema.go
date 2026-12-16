package main

import (
	_ "embed"
	"fmt"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v5"
)

//go:embed schemadata/vsla-provenance-v1.schema.json
var embeddedSchema []byte

const schemaURL = "https://vsla.dev/provenance/v1/schema.json"

type Schemas struct {
	c *jsonschema.Compiler
}

func NewSchemas(raw []byte) (*Schemas, error) {
	c := jsonschema.NewCompiler()
	c.Draft = jsonschema.Draft2020
	c.AssertFormat = true
	if err := c.AddResource(schemaURL, strings.NewReader(string(raw))); err != nil {
		return nil, err
	}
	return &Schemas{c: c}, nil
}

// Validate validates v against the root schema (fragment "") or one of its $defs.
func (s *Schemas) Validate(fragment string, v interface{}) error {
	sch, err := s.c.Compile(schemaURL + fragment)
	if err != nil {
		return fmt.Errorf("schema: %v", err)
	}
	if err := sch.Validate(v); err != nil {
		msg := err.Error()
		// keep the first few lines only
		lines := strings.Split(msg, "\n")
		if len(lines) > 4 {
			lines = lines[:4]
		}
		return fmt.Errorf("%s", strings.Join(lines, "; "))
	}
	return nil
}
