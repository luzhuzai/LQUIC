package http3

import (
	"net/http"
	"testing"
)

func TestParsePriority(t *testing.T) {
	tests := []struct {
		name   string
		values []string
		want   Priority
	}{
		{name: "default", want: Priority{Urgency: 3}},
		{name: "both members", values: []string{"u=1, i"}, want: Priority{Urgency: 1, Incremental: true}},
		{name: "combined field lines", values: []string{"u=6", "i=?1"}, want: Priority{Urgency: 6, Incremental: true}},
		{name: "unknown member ignored", values: []string{"foo=\"bar\", u=0"}, want: Priority{Urgency: 0}},
		{name: "out of range uses default urgency", values: []string{"u=8, i"}, want: Priority{Urgency: 3, Incremental: true}},
		{name: "wrong type uses member defaults", values: []string{"u=\"1\", i=?1"}, want: Priority{Urgency: 3, Incremental: true}},
		{name: "malformed field defaults", values: []string{"u=1, i=?2"}, want: Priority{Urgency: 3}},
		{name: "duplicate last member wins", values: []string{"u=1, u=2"}, want: Priority{Urgency: 2}},
		{name: "multiple lines last wins", values: []string{"u=1, i", "u=5, i=?0"}, want: Priority{Urgency: 5}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := ParsePriority(test.values); got != test.want {
				t.Fatalf("ParsePriority(%q) = %+v, want %+v", test.values, got, test.want)
			}
		})
	}
}

func TestFormatAndSetRequestPriority(t *testing.T) {
	header := make(http.Header)
	SetRequestPriority(header, 2, true)
	got := ParsePriority(header.Values("Priority"))
	if got != (Priority{Urgency: 2, Incremental: true}) {
		t.Fatalf("priority round trip = %+v", got)
	}
	SetRequestPriority(header, 9, false)
	if got := ParsePriority(header.Values("Priority")); got != DefaultPriority {
		t.Fatalf("invalid urgency was not normalized: %+v", got)
	}
}

func TestParsePriorityUpdate(t *testing.T) {
	// HTTP/3 varint 0 followed by a valid Priority field value.
	id, priority, err := parsePriorityUpdate(framePriorityUpdateRequest, []byte{0, 'u', '=', '4', ',', ' ', 'i'})
	if err != nil {
		t.Fatal(err)
	}
	if id != 0 || priority != (Priority{Urgency: 4, Incremental: true}) {
		t.Fatalf("parsed update = stream %d, %+v", id, priority)
	}
	if _, _, err := parsePriorityUpdate(framePriorityUpdateRequest, nil); err == nil {
		t.Fatal("malformed priority update accepted")
	}
	// Stream ID 1 is server-initiated bidirectional, not a request stream.
	if _, _, err := parsePriorityUpdate(framePriorityUpdateRequest, []byte{1}); err == nil {
		t.Fatal("non-request stream target accepted")
	}
}
