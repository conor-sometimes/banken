// Package yamlsafe decodes YAML with library panics turned into errors.
//
// yaml.v3 can panic on malformed input (a null merge key beside a mapping
// key, for one). Rules, config and response policy are all read from files, and
// a bad file must come back as a load error, not take the detector down.
package yamlsafe

import (
	"bytes"
	"fmt"

	"gopkg.in/yaml.v3"
)

// Unmarshal is yaml.Unmarshal that never panics.
func Unmarshal(data []byte, out any) (err error) {
	defer recoverTo(&err)
	return yaml.Unmarshal(data, out)
}

// UnmarshalStrict decodes the first YAML document in data and rejects unknown
// fields. Like yaml.Decoder, it returns io.EOF for empty input.
func UnmarshalStrict(data []byte, out any) (err error) {
	defer recoverTo(&err)
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	return dec.Decode(out)
}

func recoverTo(err *error) {
	if r := recover(); r != nil {
		*err = fmt.Errorf("yaml: parser panic: %v", r)
	}
}
