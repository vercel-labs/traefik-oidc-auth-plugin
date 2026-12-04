package traefik_oidc_auth_plugin

import (
	"sync"
	"time"
)

// tokenCacheEntry represents a single node in the doubly-linked LRU list
type tokenCacheEntry struct {
	key       [32]byte
	expiresAt time.Time
	prev      *tokenCacheEntry
	next      *tokenCacheEntry
}

// tokenLRU is a thread-safe, bounded LRU cache with per-entry TTL for
// caching token validation outcomes.
//
// Entries are stored in a hash map for O(1) lookup and linked in a doubly-linked
// list ordered from most-recently-used (head) to least-recently-used (tail).
type tokenLRU struct {
	mu       sync.Mutex
	capacity int
	entries  map[[32]byte]*tokenCacheEntry
	head     *tokenCacheEntry
	tail     *tokenCacheEntry
}

// newTokenLRU initializes a bounded token LRU cache with pre-allocated map capacity.
func newTokenLRU(capacity int) tokenLRU {
	if capacity <= 0 {
		capacity = maxValidatedTokenCacheSize
	}
	return tokenLRU{
		capacity: capacity,
		entries:  make(map[[32]byte]*tokenCacheEntry, capacity),
	}
}

// get reports whether key is present and unexpired in the cache.
// On a valid hit, the entry is promoted to the front (most-recently-used).
// On an expired hit, the entry is lazily evicted from both the list and map.
func (c *tokenLRU) get(key [32]byte, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.entries == nil {
		return false
	}

	node, ok := c.entries[key]
	if !ok {
		return false
	}

	// Lazily evict expired entries so stale entries do not linger in the cache
	if !now.Before(node.expiresAt) {
		c.removeNode(node)
		delete(c.entries, key)
		return false
	}

	// Promote the accessed node to the head of the LRU list
	c.moveToFront(node)
	return true
}

// put inserts or updates key with the given expiration time.
// If the cache is at capacity, the least-recently-used entry (tail) is evicted
// before inserting the new entry so the underlying map never grows past capacity.
func (c *tokenLRU) put(key [32]byte, expiresAt time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Lazy-initialize if the struct was created as a zero value (e.g. in tests)
	if c.capacity <= 0 {
		c.capacity = maxValidatedTokenCacheSize
	}
	if c.entries == nil {
		c.entries = make(map[[32]byte]*tokenCacheEntry, c.capacity)
	}

	// Update existing entry's TTL and promote it to most-recently-used
	node, ok := c.entries[key]
	if ok {
		node.expiresAt = expiresAt
		c.moveToFront(node)
		return
	}

	// Evict the least-recently-used entry (tail) before inserting to keep map size <= capacity
	if len(c.entries) >= c.capacity && c.tail != nil {
		evicted := c.tail
		c.removeNode(evicted)
		delete(c.entries, evicted.key)
	}

	// Insert the new entry at the head (most-recently-used)
	node = &tokenCacheEntry{
		key:       key,
		expiresAt: expiresAt,
	}
	c.pushFront(node)
	c.entries[key] = node
}

// purgeExpired removes all entries whose expiration time is at or before now
// and returns the number of entries removed.
func (c *tokenLRU) purgeExpired(now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()

	var purged int
	for node := c.head; node != nil; {
		// Capture next before potentially unlinking node from the list
		next := node.next
		if !now.Before(node.expiresAt) {
			c.removeNode(node)
			delete(c.entries, node.key)
			purged++
		}
		node = next
	}

	return purged
}

// pushFront inserts node at the head (most-recently-used end) of the doubly-linked list.
// Caller must hold c.mu.
func (c *tokenLRU) pushFront(node *tokenCacheEntry) {
	node.prev = nil
	node.next = c.head
	if c.head != nil {
		c.head.prev = node
	}
	c.head = node

	// If the list was empty, the new head is also the tail
	if c.tail == nil {
		c.tail = node
	}
}

// removeNode unlinks node from the doubly-linked list and clears its neighbors.
// Caller must hold c.mu.
func (c *tokenLRU) removeNode(node *tokenCacheEntry) {
	// Rewire the previous neighbor (or advance head if removing the first node)
	if node.prev != nil {
		node.prev.next = node.next
	} else {
		c.head = node.next
	}

	// Rewire the next neighbor (or rewind tail if removing the last node)
	if node.next != nil {
		node.next.prev = node.prev
	} else {
		c.tail = node.prev
	}

	// Clear pointers to avoid retaining references
	node.prev = nil
	node.next = nil
}

// moveToFront relocates an existing node in the list to the head (most-recently-used).
// Caller must hold c.mu.
func (c *tokenLRU) moveToFront(node *tokenCacheEntry) {
	if c.head == node {
		return
	}
	c.removeNode(node)
	c.pushFront(node)
}
