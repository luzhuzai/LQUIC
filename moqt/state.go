package moqt

import (
	"errors"
	"fmt"
	"slices"
	"sync"
)

// TrackName is a fully qualified MOQT track name.
type TrackName struct {
	Namespace Namespace
	Name      []byte
}

func (t TrackName) key() string {
	b, _ := t.Namespace.appendTo(nil)
	b = append(b, 0xff)
	b = append(b, t.Name...)
	return string(b)
}

type Track struct {
	Name       TrackName
	Alias      uint64
	Properties []KeyValue
	Largest    *Location
	Objects    []Object
	Ended      bool
}

type Subscription struct {
	ID       uint64
	Track    TrackName
	Start    *Location
	End      *Location
	Paused   bool
	Objects  chan Object
	closed   bool
	reliable bool
	lagged   bool
	fill     *fillSnapshot
}

// Broker is the protocol-layer publisher/subscriber/relay state model. It
// routes immutable track objects among in-process sessions and can also be
// used as a relay cache. ServeRelay attaches WebTransport sessions.
type Broker struct {
	mu               sync.RWMutex
	tracks           map[string]*Track
	subs             map[uint64]*Subscription
	nextAlias        uint64
	nextSubscription uint64
}

func NewBroker() *Broker {
	return &Broker{tracks: make(map[string]*Track), subs: make(map[uint64]*Subscription)}
}

func (b *Broker) PublishTrack(name TrackName, properties []KeyValue) (uint64, error) {
	if err := validateTrackName(name); err != nil {
		return 0, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	key := name.key()
	if _, ok := b.tracks[key]; ok {
		return 0, errors.New("moqt: track already published")
	}
	b.nextAlias++
	t := &Track{Name: TrackName{Namespace: cloneNamespace(name.Namespace), Name: append([]byte(nil), name.Name...)}, Alias: b.nextAlias, Properties: cloneKVs(properties)}
	b.tracks[key] = t
	return t.Alias, nil
}

func (b *Broker) UnpublishTrack(name TrackName) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.tracks, name.key())
	b.closeSubscriptions(name)
}

func (b *Broker) closeSubscriptions(name TrackName) {
	for id, s := range b.subs {
		if s.Track.key() == name.key() && !s.closed {
			s.closed = true
			close(s.Objects)
			delete(b.subs, id)
		}
	}
}

// Subscribe creates a bounded object queue. A full subscriber queue drops the
// object, matching the lossy application behavior needed by datagram delivery.
func (b *Broker) Subscribe(id uint64, track TrackName, start, end *Location, queue int) (*Subscription, error) {
	if err := validateTrackName(track); err != nil {
		return nil, err
	}
	if queue <= 0 {
		queue = 32
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.subscribeLocked(id, track, start, end, queue, false)
}
func (b *Broker) subscribeLocked(id uint64, track TrackName, start, end *Location, queue int, live bool) (*Subscription, error) {
	if _, ok := b.subs[id]; ok {
		return nil, errors.New("moqt: duplicate subscription ID")
	}
	s := &Subscription{ID: id, reliable: live, Track: TrackName{Namespace: cloneNamespace(track.Namespace), Name: append([]byte(nil), track.Name...)}, Objects: make(chan Object, queue)}
	if start != nil {
		v := *start
		s.Start = &v
	}
	if end != nil {
		v := *end
		s.End = &v
	}
	b.subs[id] = s
	if live {
		return s, nil
	}
	if t := b.tracks[track.key()]; t != nil {
		for _, o := range t.Objects {
			if s.Start != nil && locationCmp(o.Location, *s.Start) < 0 {
				continue
			}
			if s.End != nil && locationCmp(o.Location, *s.End) > 0 {
				continue
			}
			select {
			case s.Objects <- cloneObject(o):
			default:
				return s, nil
			}
		}
	}
	return s, nil
}

func (b *Broker) SetPaused(id uint64, paused bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.subs[id]
	if s == nil || s.closed {
		return errors.New("moqt: subscription not found")
	}
	s.Paused = paused
	return nil
}

func (b *Broker) Unsubscribe(id uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.subs[id]
	if s == nil {
		return
	}
	if !s.closed {
		s.closed = true
		close(s.Objects)
	}
	delete(b.subs, id)
}

// PublishObject adds an immutable object to the local cache and fans it out to
// matching active subscriptions. The returned count is the number enqueued.
func (b *Broker) PublishObject(name TrackName, obj Object) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.publishLocked(name, obj)
}
func (b *Broker) publishLocked(name TrackName, obj Object) (int, error) {
	t := b.tracks[name.key()]
	if t == nil {
		return 0, errors.New("moqt: track not published")
	}
	if t.Ended || obj.RangeEnd != 0 {
		return 0, fmt.Errorf("%w: cannot publish object", ErrProtocol)
	}
	idx, found := slices.BinarySearchFunc(t.Objects, obj.Location, func(o Object, l Location) int { return locationCmp(o.Location, l) })
	if found {
		return 0, fmt.Errorf("%w: object location is immutable and already exists", ErrProtocol)
	}
	if obj.DefaultPriority {
		obj.Priority = 128
		for _, p := range t.Properties {
			if p.Type == 0x0e {
				obj.Priority = uint8(p.Integer)
			}
		}
	}
	obj = cloneObject(obj)
	t.Objects = slices.Insert(t.Objects, idx, obj)
	if t.Largest == nil || locationCmp(*t.Largest, obj.Location) < 0 {
		l := obj.Location
		t.Largest = &l
	}
	count := 0
	for _, s := range b.subs {
		if s.closed || s.Paused || s.Track.key() != name.key() {
			continue
		}
		if s.Start != nil && locationCmp(obj.Location, *s.Start) < 0 {
			continue
		}
		if s.End != nil && locationCmp(obj.Location, *s.End) > 0 {
			continue
		}
		copyObj := cloneObject(obj)
		select {
		case s.Objects <- copyObj:
			count++
		default:
			// Reliable relay traffic must not be dropped silently.
			if s.reliable && !obj.Datagram {
				s.closed = true
				s.lagged = true
				close(s.Objects)
				delete(b.subs, s.ID)
			}
		}
	}
	return count, nil
}

func (b *Broker) Lookup(name TrackName) (Track, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	t := b.tracks[name.key()]
	if t == nil {
		return Track{}, false
	}
	out := *t
	out.Name = TrackName{Namespace: cloneNamespace(t.Name.Namespace), Name: append([]byte(nil), t.Name.Name...)}
	out.Properties = cloneKVs(t.Properties)
	out.Objects = make([]Object, len(t.Objects))
	for i := range t.Objects {
		out.Objects[i] = cloneObject(t.Objects[i])
	}
	if t.Largest != nil {
		l := *t.Largest
		out.Largest = &l
	}
	return out, true
}

// MatchingTracks returns all currently published tracks under a namespace
// prefix, which is the core lookup operation used by SUBSCRIBE_TRACKS relays.
func (b *Broker) MatchingTracks(prefix Namespace) []TrackName {
	b.mu.RLock()
	defer b.mu.RUnlock()
	var out []TrackName
	for _, t := range b.tracks {
		if t.Name.Namespace.HasPrefix(prefix) {
			out = append(out, TrackName{Namespace: cloneNamespace(t.Name.Namespace), Name: append([]byte(nil), t.Name.Name...)})
		}
	}
	return out
}

func locationCmp(a, b Location) int {
	if a.Group < b.Group {
		return -1
	}
	if a.Group > b.Group {
		return 1
	}
	if a.Object < b.Object {
		return -1
	}
	if a.Object > b.Object {
		return 1
	}
	return 0
}
func validateTrackName(name TrackName) error {
	if len(name.Name) > 4096 {
		return fmt.Errorf("%w: track name exceeds 4096 bytes", ErrProtocol)
	}
	_, err := name.Namespace.appendTo(nil)
	if err != nil {
		return err
	}
	if namespaceBytes(name.Namespace)+len(name.Name) > 4096 {
		return fmt.Errorf("%w: full track name exceeds 4096 bytes", ErrProtocol)
	}
	return nil
}
func cloneKVs(kvs []KeyValue) []KeyValue {
	r := make([]KeyValue, len(kvs))
	for i, k := range kvs {
		r[i] = k
		r[i].Bytes = append([]byte(nil), k.Bytes...)
	}
	return r
}
func cloneObject(o Object) Object {
	o.Payload = append([]byte(nil), o.Payload...)
	o.Properties = cloneKVs(o.Properties)
	if o.Status != nil {
		s := *o.Status
		o.Status = &s
	}
	return o
}
