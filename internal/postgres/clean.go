package postgres

// Postgres refuses NUL characters and bytes that are not UTF-8, in text and in
// JSON. A value holding one would fail to save for ever, so every text goes
// through here on its way in.

import (
	"bytes"
	"encoding/json"
	"strings"
)

// clean drops NUL and replaces what is not UTF-8.
func clean(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "")
}

// jsonb is v as JSON for a jsonb column, nil (NULL) for a nil value.
func jsonb(v any) ([]byte, error) {
	b, err := json.Marshal(v) // replaces what is not UTF-8
	if err != nil || bytes.Equal(b, []byte("null")) {
		return nil, err
	}
	if !bytes.Contains(b, []byte(`\u0000`)) {
		return b, nil
	}
	var tree any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&tree); err != nil {
		return nil, err
	}
	return json.Marshal(cleanTree(tree))
}

func cleanTree(v any) any {
	switch t := v.(type) {
	case string:
		return clean(t)
	case []any:
		for i := range t {
			t[i] = cleanTree(t[i])
		}
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[clean(k)] = cleanTree(x)
		}
		return out
	}
	return v
}

// jsonText is a document for a json column, which keeps it as written: only
// bytes that are not UTF-8 are replaced. A valid document has no raw NUL.
func jsonText(b []byte) []byte {
	if b == nil {
		return nil
	}
	return bytes.ToValidUTF8(b, []byte("\uFFFD"))
}

// fromJSON reads a jsonb column into v; NULL leaves v alone.
func fromJSON(b []byte, v any) error {
	if b == nil {
		return nil
	}
	return json.Unmarshal(b, v)
}
