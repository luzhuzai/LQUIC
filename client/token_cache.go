package client

import (
	"bytes"
	"container/list"
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/luzhuzai/LQUIC/internal/transport"
)

// TokenCache stores NEW_TOKEN values separately from TLS session tickets.
// Pop must consume the value atomically. Implementations must be safe for
// concurrent use and must not call back into the connection during Put.
type TokenCache interface {
	Put(key string, token []byte)
	Pop(key string) []byte
}

// NewTokenCache returns a bounded LRU storing the newest unused token for
// each server. Reuse the cache across Client instances to avoid a Retry.
func NewTokenCache(capacity int) TokenCache {
	if capacity <= 0 {
		capacity = 64
	}
	return &tokenCache{capacity: capacity, byServer: make(map[string]*list.Element)}
}

type tokenCache struct {
	mu       sync.Mutex
	capacity int
	byServer map[string]*list.Element
	lru      list.List
}

type cachedToken struct {
	key   string
	value []byte
}

func (c *tokenCache) Put(key string, token []byte) {
	if len(token) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if old := c.byServer[key]; old != nil {
		c.lru.Remove(old)
	}
	c.byServer[key] = c.lru.PushFront(cachedToken{key, bytes.Clone(token)})
	if c.lru.Len() > c.capacity {
		expired := c.lru.Remove(c.lru.Back()).(cachedToken)
		delete(c.byServer, expired.key)
	}
}

func (c *tokenCache) Pop(key string) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	found := c.byServer[key]
	if found == nil {
		return nil
	}
	delete(c.byServer, key)
	return c.lru.Remove(found).(cachedToken).value
}

func (c *Client) useAddressTokens(cfg *transport.ConnConfig, serverName string, remote *net.UDPAddr) {
	cache := c.config.TokenCache
	if cache == nil {
		return
	}
	// Scope the token to the authenticated name and port. When SNI is
	// absent, use the remote address instead.
	if serverName == "" {
		serverName = remote.IP.String()
	}
	key := fmt.Sprintf("%08x/%s/%d", uint32(cfg.Version), strings.ToLower(serverName), remote.Port)
	// Leave room in an Initial for the header and first CRYPTO fragment.
	maxToken := cfg.MaxDatagramSize - 100
	if token := cache.Pop(key); len(token) > 0 && len(token) <= maxToken {
		cfg.InitialToken = bytes.Clone(token)
	}
	cfg.OnNewToken = func(token []byte) {
		if len(token) > 0 && len(token) <= maxToken {
			cache.Put(key, bytes.Clone(token))
		}
	}
}
