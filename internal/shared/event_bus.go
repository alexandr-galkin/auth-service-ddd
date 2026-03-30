package shared

import (
	"context"
)

// DomainEvent - интерфейс доменного события (опционально)
type DomainEvent interface {
	EventName() string
	AggregateID() uint64
}

// EventBus - универсальный интерфейс шины событий
// Принимает любой тип события
type EventBus interface {
	Publish(ctx context.Context, event interface{}) error
}

// InMemoryEventBus - in-memory реализация шины событий
type InMemoryEventBus struct{}

func NewInMemoryEventBus() *InMemoryEventBus {
	return &InMemoryEventBus{}
}

func (b *InMemoryEventBus) Publish(ctx context.Context, event interface{}) error {
	// В реальном проекте здесь отправка в Kafka/RabbitMQ
	// Для разработки просто игнорируем
	return nil
}
