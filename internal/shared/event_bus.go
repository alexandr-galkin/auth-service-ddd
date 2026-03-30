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
