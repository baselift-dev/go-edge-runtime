package runtime

import (
	"bytes"
	"encoding/json"
)

// Preserve integer tokens when the private control request decodes nested S3
// options. They are converted to the typed host-side AWS configuration later.
type S3FSConfig map[string]any

func (c *S3FSConfig) UnmarshalJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value map[string]any
	if err := decoder.Decode(&value); err != nil {
		return err
	}
	*c = value
	return nil
}
