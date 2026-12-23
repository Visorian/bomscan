package errcode

import (
	"encoding/json"
	"io"
)

// WriteJSON writes err as one JSON object on one line. An empty code becomes Failed.
func WriteJSON(w io.Writer, code string, err error) {
	if code == "" {
		code = Failed
	}
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Details any    `json:"details,omitempty"`
	}{code, err.Error(), DetailsOf(err)})
}
