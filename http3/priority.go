package http3

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/dunglas/httpsfv"
)

// Priority is the HTTP priority defined by RFC 9218.
type Priority struct {
	Urgency     uint8
	Incremental bool
}

// DefaultPriority is RFC 9218's default priority: urgency 3, non-incremental.
var DefaultPriority = Priority{Urgency: 3}

// ParsePriority parses one or more Priority field values. Invalid structured
// fields are ignored and result in RFC 9218's default priority.
func ParsePriority(values []string) Priority {
	priority := DefaultPriority
	if len(values) == 0 {
		return priority
	}
	// RFC 9651 §4.2.2 requires the last value of each dictionary key.
	dict, err := httpsfv.UnmarshalDictionary(values)
	if err != nil {
		return priority
	}
	if member, ok := dict.Get("u"); ok {
		if item, ok := member.(httpsfv.Item); ok {
			if value, ok := item.Value.(int64); ok && value >= 0 && value <= 7 {
				priority.Urgency = uint8(value)
			}
		}
	}
	if member, ok := dict.Get("i"); ok {
		if item, ok := member.(httpsfv.Item); ok {
			if value, ok := item.Value.(bool); ok {
				priority.Incremental = value
			}
		}
	}
	return priority
}

// FormatPriority returns a canonical Priority field value. Invalid urgency is
// normalized to the RFC default.
func FormatPriority(priority Priority) string {
	if priority.Urgency > 7 {
		priority.Urgency = DefaultPriority.Urgency
	}
	dict := httpsfv.NewDictionary()
	dict.Add("u", httpsfv.NewItem(int64(priority.Urgency)))
	dict.Add("i", httpsfv.NewItem(priority.Incremental))
	value, err := httpsfv.Marshal(dict)
	if err != nil { // All values above are valid structured-field items.
		return "u=3, i=?0"
	}
	return value
}

// SetRequestPriority writes the RFC 9218 Priority field to req.
func SetRequestPriority(reqHeader http.Header, urgency uint8, incremental bool) {
	if reqHeader == nil {
		return
	}
	if urgency > 7 {
		urgency = DefaultPriority.Urgency
	}
	reqHeader.Set("Priority", FormatPriority(Priority{Urgency: urgency, Incremental: incremental}))
}

var errPriorityTarget = errors.New("http3: invalid PRIORITY_UPDATE request stream ID")

func parsePriorityUpdate(typ uint64, payload []byte) (uint64, Priority, error) {
	streamID, n, err := decodeVarintBytes(payload)
	if err != nil {
		return 0, DefaultPriority, fmt.Errorf("http3: malformed PRIORITY_UPDATE frame: %w", err)
	}
	if typ == framePriorityUpdateRequest && streamID&3 != 0 {
		return 0, DefaultPriority, errPriorityTarget
	}
	return streamID, ParsePriority([]string{string(payload[n:])}), nil
}
