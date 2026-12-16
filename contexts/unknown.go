package contexts

import (
	"bytes"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
)

type plainFile File

type plainContext Context

var (
	fileFields    = jsonFieldNames(reflect.TypeFor[plainFile]())
	contextFields = jsonFieldNames(reflect.TypeFor[plainContext]())
)

// UnmarshalJSON decodes the modelled fields and keeps every other top-level
// key so MarshalJSON can write it back.
func (f *File) UnmarshalJSON(data []byte) error {
	var p plainFile
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	extra, err := unknownFields(data, fileFields)
	if err != nil {
		return err
	}
	*f = File(p)
	f.extra = extra
	return nil
}

// MarshalJSON writes the modelled fields followed by any unknown fields read
// by UnmarshalJSON.
func (f File) MarshalJSON() ([]byte, error) {
	known, err := json.Marshal(plainFile(f))
	if err != nil {
		return nil, err
	}
	return appendFields(known, f.extra)
}

// UnmarshalJSON decodes the modelled fields and keeps every other key so
// MarshalJSON can write it back.
func (c *Context) UnmarshalJSON(data []byte) error {
	var p plainContext
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	extra, err := unknownFields(data, contextFields)
	if err != nil {
		return err
	}
	*c = Context(p)
	c.extra = extra
	if c.Sub != "" {
		c.LegacyHandle = ""
	}
	return nil
}

// MarshalJSON writes the modelled fields followed by any unknown fields read
// by UnmarshalJSON.
func (c Context) MarshalJSON() ([]byte, error) {
	// Binaries built before Sub read the keychain account from "handle", and
	// rewrite the file without "sub". Remove after 2027-03-16, once every
	// entire-core can be presumed to use this package.
	if c.Sub != "" {
		c.LegacyHandle = c.Sub
	}
	known, err := json.Marshal(plainContext(c))
	if err != nil {
		return nil, err
	}
	return appendFields(known, c.extra)
}

func (c *Context) inheritExtra(prev *Context) {
	for k, v := range prev.extra {
		if _, ok := c.extra[k]; ok {
			continue
		}
		if c.extra == nil {
			c.extra = make(map[string]json.RawMessage, len(prev.extra))
		}
		c.extra[k] = v
	}
}

// unknownFields returns the keys of the JSON object data that no modelled
// field claims. encoding/json matches keys to fields case-insensitively, so a
// key is known if it folds to a field name; keeping it as well would write the
// field twice.
func unknownFields(data []byte, known []string) (map[string]json.RawMessage, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	maps.DeleteFunc(raw, func(k string, _ json.RawMessage) bool {
		return slices.ContainsFunc(known, func(name string) bool { return strings.EqualFold(k, name) })
	})
	if len(raw) == 0 {
		return nil, nil
	}
	return raw, nil
}

// appendFields splices extra into the JSON object known, after its existing
// members, in key order.
func appendFields(known []byte, extra map[string]json.RawMessage) ([]byte, error) {
	if len(extra) == 0 {
		return known, nil
	}
	var b bytes.Buffer
	b.Write(known[:len(known)-1])
	sep := len(known) > 2
	for _, k := range slices.Sorted(maps.Keys(extra)) {
		if sep {
			b.WriteByte(',')
		}
		sep = true
		key, err := json.Marshal(k)
		if err != nil {
			return nil, err
		}
		b.Write(key)
		b.WriteByte(':')
		b.Write(extra[k])
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

func jsonFieldNames(t reflect.Type) []string {
	var names []string
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		switch name {
		case "-":
			continue
		case "":
			name = f.Name
		}
		names = append(names, name)
	}
	return names
}
