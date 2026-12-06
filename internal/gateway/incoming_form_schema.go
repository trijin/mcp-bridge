package gateway

import (
	"bytes"
	"encoding/json"
	"maps"
	"math/big"
	"slices"
	"strconv"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type toolFormSchema struct {
	schema *jsonschema.Resolved
	bounds map[string]numericFormBounds
}

type numericFormBounds struct {
	integer  bool
	min, max *big.Rat
}

// Only forward the protocol-defined fields for the supported request type.
// Keep the schema as raw JSON to preserve the upstream's numeric values.
func readToolForm(raw json.RawMessage, result *mcp.CallToolResult) (*toolForm, error) {
	var envelope map[string]json.RawMessage
	var requests map[string]struct {
		Method string                     `json:"method"`
		Params map[string]json.RawMessage `json:"params"`
	}
	if json.Unmarshal(raw, &envelope) != nil || json.Unmarshal(envelope["inputRequests"], &requests) != nil ||
		len(requests) != len(result.InputRequests) || result.IsError || len(result.Content) != 0 || result.StructuredContent != nil {
		return nil, errToolForm
	}
	f := &toolForm{upstreamState: result.RequestState, schemas: make(map[string]*toolFormSchema, len(requests))}
	safe := make(mcp.InputRequestMap, len(requests))
	for key, req := range requests {
		p, ok := result.InputRequests[key].(*mcp.ElicitParams)
		if !ok || req.Method != "elicitation/create" || key == "" || len(key) > 128 ||
			p.Message == "" || p.URL != "" || p.ElicitationID != "" || req.Params["url"] != nil || req.Params["elicitationId"] != nil ||
			(req.Params["mode"] != nil && p.Mode != "form") {
			return nil, errToolForm
		}
		schema := req.Params["requestedSchema"]
		f.schemas[key] = compileToolFormSchema(schema)
		if f.schemas[key] == nil {
			return nil, errToolForm
		}
		safe[key] = &mcp.ElicitParams{Mode: "form", Message: p.Message, RequestedSchema: schema}
	}
	var err error
	f.requests, err = json.Marshal(safe)
	if err != nil {
		return nil, errToolForm
	}
	return f, nil
}

func formObject(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	var fields map[string]json.RawMessage
	err := json.Unmarshal(raw, &fields)
	return fields, err == nil && fields != nil
}

func allowedFormFields(fields map[string]json.RawMessage, allowed string) bool {
	for name := range fields {
		if !slices.Contains(strings.Fields(allowed), name) {
			return false
		}
	}
	return true
}

func compileToolFormSchema(raw json.RawMessage) *toolFormSchema {
	root, ok := formObject(raw)
	props, propsOK := formObject(root["properties"])
	if !ok || !propsOK || !incomingObjectSchema(raw) || !allowedFormFields(root, "$schema type properties required") {
		return nil
	}
	if dialect := root["$schema"]; dialect != nil {
		var uri string
		if json.Unmarshal(dialect, &uri) != nil || uri != "https://json-schema.org/draft/2020-12/schema" {
			return nil
		}
	}
	f := &toolFormSchema{bounds: make(map[string]numericFormBounds)}
	for name, prop := range props {
		fields, ok := formObject(prop)
		var kind string
		if !ok || json.Unmarshal(fields["type"], &kind) != nil {
			return nil
		}
		fieldsOK := false
		switch kind {
		case "string":
			fieldsOK = allowedFormFields(fields, "type title description minLength maxLength format default enum enumNames oneOf") &&
				validFormChoices(fields["enum"], fields["oneOf"])
			if format := fields["format"]; format != nil {
				var name string
				if json.Unmarshal(format, &name) != nil || !slices.Contains([]string{"email", "uri", "date", "date-time"}, name) {
					return nil
				}
			}
		case "boolean":
			fieldsOK = allowedFormFields(fields, "type title description default")
		case "integer", "number":
			fieldsOK = allowedFormFields(fields, "type title description default minimum maximum")
			min, max := formNumber(string(fields["minimum"])), formNumber(string(fields["maximum"]))
			if fields["minimum"] != nil && min == nil || fields["maximum"] != nil && max == nil || min != nil && max != nil && min.Cmp(max) > 0 {
				return nil
			}
			f.bounds[name] = numericFormBounds{integer: kind == "integer", min: min, max: max}
			delete(fields, "minimum")
			delete(fields, "maximum")
			props[name], _ = json.Marshal(fields)
		case "array":
			items, ok := formObject(fields["items"])
			fieldsOK = allowedFormFields(fields, "type title description default minItems maxItems uniqueItems items") && ok &&
				allowedFormFields(items, "type enum anyOf") && (items["enum"] != nil || items["anyOf"] != nil) &&
				(items["type"] == nil || string(items["type"]) == `"string"`) && validFormChoices(items["enum"], items["anyOf"])
		}
		if !fieldsOK {
			return nil
		}
	}
	root["properties"], _ = json.Marshal(props)
	// A continuation may carry only values for fields shown by this form.
	root["additionalProperties"] = json.RawMessage("false")
	clean, _ := json.Marshal(root)
	var schema jsonschema.Schema
	if json.Unmarshal(clean, &schema) != nil {
		return nil
	}
	for _, name := range schema.Required {
		if props[name] == nil {
			return nil
		}
	}
	var err error
	f.schema, err = schema.Resolve(nil)
	if err != nil {
		return nil
	}
	return f
}

func validFormChoices(rawEnum, rawNamed json.RawMessage) bool {
	if rawEnum != nil {
		var choices []*string
		if json.Unmarshal(rawEnum, &choices) != nil || len(choices) == 0 {
			return false
		}
		for _, choice := range choices {
			if choice == nil {
				return false
			}
		}
	}
	if rawNamed != nil {
		var choices []map[string]json.RawMessage
		if json.Unmarshal(rawNamed, &choices) != nil || len(choices) == 0 {
			return false
		}
		for _, choice := range choices {
			var value, title *string
			if !allowedFormFields(choice, "const title") || json.Unmarshal(choice["const"], &value) != nil ||
				json.Unmarshal(choice["title"], &title) != nil || value == nil || title == nil {
				return false
			}
		}
	}
	return true
}

func formNumber(number string) *big.Rat {
	// The schema library accepts json.Number. Bound the exponent before
	// converting the value to a rational, including values that underflow float64.
	if len(number) == 0 || len(number) > 128 || number[0] != '-' && (number[0] < '0' || number[0] > '9') {
		return nil
	}
	if i := strings.IndexAny(number, "eE"); i >= 0 {
		exponent, err := strconv.Atoi(number[i+1:])
		if err != nil || exponent < -400 || exponent > 400 {
			return nil
		}
	}
	n, _ := new(big.Rat).SetString(number)
	return n
}

func (f *toolForm) answers(raw json.RawMessage, typed mcp.InputResponseMap) (mcp.InputResponseMap, bool, bool) {
	if len(raw) > toolFormAnswersBytes {
		return nil, false, false
	}
	if len(raw) == 0 && len(typed) == 0 {
		return nil, true, true
	}
	responses, ok := formObject(raw)
	if !ok || len(responses) != len(typed) || len(responses) > len(f.schemas) {
		return nil, false, false
	}
	safe := make(mcp.InputResponseMap, len(responses))
	for key, raw := range responses {
		schema := f.schemas[key]
		_, ok := typed[key].(*mcp.ElicitResult)
		fields, object := formObject(raw)
		clean := &mcp.ElicitResult{}
		if schema == nil || !ok || !object || json.Unmarshal(fields["action"], &clean.Action) != nil {
			return nil, false, false
		}
		switch clean.Action {
		case "accept":
			clean.Content = make(map[string]any)
			if content := fields["content"]; content != nil {
				decoder := json.NewDecoder(bytes.NewReader(content))
				decoder.UseNumber()
				if decoder.Decode(&clean.Content) != nil || clean.Content == nil {
					return nil, false, false
				}
			}
			if !schema.valid(clean.Content) {
				return nil, false, false
			}
		case "decline", "cancel":
			// Only acceptance carries submitted data.
		default:
			return nil, false, false
		}
		safe[key] = clean
	}
	return safe, len(safe) != len(f.schemas), true
}

func (f *toolFormSchema) valid(content map[string]any) bool {
	checked := maps.Clone(content)
	for key, value := range content {
		switch value := value.(type) {
		case json.Number:
			limits, number := f.bounds[key]
			n := formNumber(string(value))
			if !number || n == nil || limits.integer && !n.IsInt() || limits.min != nil && n.Cmp(limits.min) < 0 ||
				limits.max != nil && n.Cmp(limits.max) > 0 {
				return false
			}
			// The validator treats json.Number as a string for type checks.
			// Bounds and integer-ness have already been checked exactly.
			checked[key] = 0
		case []any:
			for _, item := range value {
				if _, ok := item.(string); !ok {
					return false
				}
			}
		}
	}
	return f.schema.Validate(checked) == nil
}
