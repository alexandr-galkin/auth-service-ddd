package shared

import (
	"context"
	"sync"
)

// EventBus - интерфейс шины событий
type EventBus interface {
	Publish(ctx context.Context, event interface{}) error
	Subscribe(handler func(event interface{}))
}

// InMemoryEventBus - in-memory реализация шины событий
type InMemoryEventBus struct {
	mu       sync.RWMutex
	handlers []func(event interface{})
}

func NewInMemoryEventBus() *InMemoryEventBus {
	return &InMemoryEventBus{
		handlers: make([]func(event interface{}), 0),
	}
}

func (b *InMemoryEventBus) Publish(ctx context.Context, event interface{}) error {
	b.mu.RLock()
	handlers := b.handlers
	b.mu.RUnlock()

	for _, handler := range handlers {
		go handler(event)
	}
	return nil
}

func (b *InMemoryEventBus) Subscribe(handler func(event interface{})) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.handlers = append(b.handlers, handler)
}
