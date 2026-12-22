package report

import (
	"encoding/json"
	"os"
)

// Write stores any report value (scanner or repo result) as indented JSON.
func Write(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0600)
}
