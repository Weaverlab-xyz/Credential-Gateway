package config

import (
	"bytes"
	"errors"
	"io"

	"gopkg.in/yaml.v3"
)

// DecodeStrict parses YAML into out and refuses fields it does not know. A misspelled or removed
// setting must stop the gateway at startup, not be ignored: a security restriction that is
// silently dropped is worse than a gateway that will not start. An empty document is accepted.
func DecodeStrict(b []byte, out any) error {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}
