package runtime

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Preserve usize options while decoding JSON instead of rounding through float64.
type TmpFSConfig map[string]any

func (c *TmpFSConfig) UnmarshalJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value map[string]any
	if err := decoder.Decode(&value); err != nil {
		return err
	}
	*c = value
	return nil
}

func tmpUnsigned(value any) (uint64, bool) {
	switch number := value.(type) {
	case json.Number:
		n, err := strconv.ParseUint(string(number), 10, 64)
		return n, err == nil
	case float64:
		if math.IsNaN(number) || math.IsInf(number, 0) || number < 0 || math.Trunc(number) != number || number >= math.Exp2(64) {
			return 0, false
		}
		return uint64(number), true
	default:
		return 0, false
	}
}

func workerTmp(dir string, options map[string]any) (string, error) {
	if options == nil {
		path := filepath.Join(dir, "tmp")
		return path, os.Mkdir(path, 0700)
	}
	base, prefix, suffix := dir, ".tmp", ""
	randomLen := 6
	for key, value := range options {
		if value == nil {
			continue
		}
		switch key {
		case "base", "prefix", "suffix":
			text, ok := value.(string)
			if !ok {
				return "", fmt.Errorf("tmpFsConfig.%s must be a string", key)
			}
			if key == "base" {
				base = text
			} else {
				if strings.ContainsAny(text, "/\\\x00") {
					return "", fmt.Errorf("invalid temporary directory name")
				}
				if key == "prefix" {
					prefix = text
				} else {
					suffix = text
				}
			}
		case "randomLen", "quota":
			n, ok := tmpUnsigned(value)
			if !ok {
				return "", fmt.Errorf("tmpFsConfig.%s must be a nonnegative integer", key)
			}
			if key == "randomLen" {
				if n > 128 {
					return "", fmt.Errorf("tmpFsConfig.randomLen exceeds 128")
				}
				randomLen = int(n)
			}
		default:
			return "", fmt.Errorf("unknown tmpFsConfig field %q", key)
		}
	}
	base, err := filepath.Abs(base)
	if err != nil {
		return "", err
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	for attempt := 0; attempt < 100; attempt++ {
		data := make([]byte, randomLen)
		if _, err = rand.Read(data); err != nil {
			return "", err
		}
		for i, b := range data {
			data[i] = alphabet[int(b)%len(alphabet)]
		}
		path := filepath.Join(base, prefix+string(data)+suffix)
		if filepath.Dir(path) != base || filepath.Base(path) == "." {
			return "", fmt.Errorf("invalid temporary directory name")
		}
		if err = os.Mkdir(path, 0700); err == nil {
			return path, nil
		}
		if !os.IsExist(err) {
			return "", err
		}
	}
	return "", fmt.Errorf("could not allocate a unique temporary directory")
}
