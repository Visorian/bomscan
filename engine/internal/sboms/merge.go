package sboms

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Visorian/bomscan/engine/internal/errcode"
)

// Merger combines bundles into one. The result depends only on what was added,
// not on the order. It copies image records with every field they have.
type Merger struct {
	records map[string][]byte
	size    int
	added   bool

	// A result names a build or time only if every input does.
	build                     []byte
	scannedAt                 *time.Time
	missingBuild, missingScan bool
}

// Add reads one bundle.
func (m *Merger) Add(data []byte) error {
	if _, err := Parse(data); err != nil {
		return err
	}
	// Parse keeps only the fields it knows, so read the records again.
	var bundle struct {
		ScannedAt string           `json:"scannedAt"`
		Build     map[string]any   `json:"build"`
		Images    []map[string]any `json:"images"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&bundle); err != nil {
		return err
	}
	if err := m.addBuild(bundle.Build); err != nil {
		return err
	}
	if err := m.addScan(bundle.ScannedAt); err != nil {
		return err
	}
	for _, image := range bundle.Images {
		if err := m.addImage(image); err != nil {
			return err
		}
	}
	m.added = true
	return nil
}

func (m *Merger) addBuild(build map[string]any) error {
	if build == nil {
		m.missingBuild = true
		return nil
	}
	encoded, err := canonical(build)
	if err != nil {
		return err
	}
	if m.build != nil && !bytes.Equal(m.build, encoded) {
		return fmt.Errorf("bundles come from different builds: %s and %s", m.build, encoded)
	}
	m.build = encoded
	return nil
}

func (m *Merger) addScan(value string) error {
	if value == "" {
		m.missingScan = true
		return nil
	}
	scannedAt, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return fmt.Errorf("scannedAt: %w", err)
	}
	if m.scannedAt == nil || scannedAt.Before(*m.scannedAt) {
		m.scannedAt = &scannedAt
	}
	return nil
}

func (m *Merger) addImage(image map[string]any) error {
	service, _ := image["service"].(string)
	if service == "" {
		return errors.New("bundle image has no service")
	}
	// Null and the empty digest or source of an earlier writer mean unknown,
	// as a missing field does.
	maps.DeleteFunc(image, func(key string, value any) bool {
		return value == nil || value == "" && (key == "digest" || key == "source")
	})
	if value, ok := image["source"]; ok {
		text, _ := value.(string)
		source, known := Source(text)
		if !known {
			return fmt.Errorf("service %q has unknown source %q", service, text)
		}
		image["source"] = source
	}
	record, err := canonical(image)
	if err != nil {
		return err
	}
	if existing, ok := m.records[service]; ok {
		if bytes.Equal(existing, record) {
			return nil
		}
		return fmt.Errorf("conflicting records for service %q: %s differ", service, strings.Join(differences(existing, record), ", "))
	}
	if m.size += len(record); m.size > MaxBytes {
		return errTooLarge
	}
	if m.records == nil {
		m.records = make(map[string][]byte)
	}
	m.records[service] = record
	return nil
}

var errTooLarge = &errcode.Failure{
	Code: errcode.LimitExceeded,
	Err:  fmt.Errorf("merged bundle exceeds the %d bytes Bomscan reads", MaxBytes),
}

// Bundle returns the merged bundle, with generator as the tool that wrote it.
func (m *Merger) Bundle(generator Generator) ([]byte, error) {
	if !m.added {
		return nil, errors.New("no bundle to merge")
	}
	result := struct {
		Schema    string            `json:"schema"`
		Generator Generator         `json:"generator"`
		ScannedAt string            `json:"scannedAt,omitempty"`
		Build     json.RawMessage   `json:"build"`
		Images    []json.RawMessage `json:"images"`
	}{Schema: Schema, Generator: generator}
	if !m.missingBuild {
		result.Build = m.build
	}
	if !m.missingScan {
		// The oldest scan, so that no record looks fresher than it is.
		result.ScannedAt = m.scannedAt.UTC().Format(time.RFC3339Nano)
	}
	for _, service := range slices.Sorted(maps.Keys(m.records)) {
		result.Images = append(result.Images, m.records[service])
	}
	encoded, err := canonical(result)
	if err != nil {
		return nil, err
	}
	encoded = append(encoded, '\n')
	if len(encoded) > MaxBytes {
		return nil, errTooLarge
	}
	return encoded, nil
}

// canonical encodes equal JSON values as equal bytes: maps have sorted keys.
// Escaping HTML would only make packages' URLs longer.
func canonical(value any) ([]byte, error) {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), nil
}

// differences names the fields in which two canonical records differ.
func differences(a, b []byte) []string {
	var left, right map[string]json.RawMessage
	if json.Unmarshal(a, &left) != nil || json.Unmarshal(b, &right) != nil {
		return nil
	}
	fields := make(map[string]struct{})
	for _, record := range []map[string]json.RawMessage{left, right} {
		for key := range record {
			if !bytes.Equal(left[key], right[key]) {
				fields[key] = struct{}{}
			}
		}
	}
	return slices.Sorted(maps.Keys(fields))
}
