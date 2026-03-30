package kafka

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/IBM/sarama"
	"go.uber.org/zap"
)

// EventHandler - обработчик событий
type EventHandler interface {
	Handle(ctx context.Context, event interface{}) error
}

// ConsumerGroup - группа консьюмеров Kafka
type ConsumerGroup struct {
	consumerGroup sarama.ConsumerGroup
	handlers      map[string]EventHandler
	logger        *zap.Logger
	topics        []string
	mu            sync.RWMutex
}

// ConsumerGroupConfig - конфигурация группы консьюмеров
type ConsumerGroupConfig struct {
	Brokers []string
	GroupID string
	Topics  []string
	Version string
}

// NewConsumerGroup - создает новую группу консьюмеров
func NewConsumerGroup(config ConsumerGroupConfig, logger *zap.Logger) (*ConsumerGroup, error) {
	kafkaConfig := sarama.NewConfig()
	kafkaConfig.Consumer.Group.Rebalance.Strategy = sarama.BalanceStrategyRoundRobin
	kafkaConfig.Consumer.Offsets.Initial = sarama.OffsetNewest
	kafkaConfig.Version = sarama.V2_6_0_0

	consumerGroup, err := sarama.NewConsumerGroup(config.Brokers, config.GroupID, kafkaConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create consumer group: %w", err)
	}

	return &ConsumerGroup{
		consumerGroup: consumerGroup,
		handlers:      make(map[string]EventHandler),
		logger:        logger,
		topics:        config.Topics,
	}, nil
}

// RegisterHandler - регистрирует обработчик для события
func (c *ConsumerGroup) RegisterHandler(eventName string, handler EventHandler) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.handlers[eventName] = handler
	c.logger.Info("registered event handler", zap.String("event", eventName))
}

// Start - запускает консьюмер
func (c *ConsumerGroup) Start(ctx context.Context) error {
	handler := &consumerGroupHandler{
		handlers: c.handlers,
		logger:   c.logger,
	}

	c.logger.Info("starting consumer group", zap.Strings("topics", c.topics))

	for {
		if err := c.consumerGroup.Consume(ctx, c.topics, handler); err != nil {
			c.logger.Error("consumer error", zap.Error(err))
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

// Close - закрывает консьюмер
func (c *ConsumerGroup) Close() error {
	return c.consumerGroup.Close()
}

// consumerGroupHandler - реализация обработчика сообщений
type consumerGroupHandler struct {
	handlers map[string]EventHandler
	logger   *zap.Logger
}

func (h *consumerGroupHandler) Setup(_ sarama.ConsumerGroupSession) error   { return nil }
func (h *consumerGroupHandler) Cleanup(_ sarama.ConsumerGroupSession) error { return nil }

func (h *consumerGroupHandler) ConsumeClaim(session sarama.ConsumerGroupSession, claim sarama.ConsumerGroupClaim) error {
	for msg := range claim.Messages() {
		// Получаем тип события из заголовков
		eventType := ""
		for _, header := range msg.Headers {
			if string(header.Key) == "event_type" {
				eventType = string(header.Value)
				break
			}
		}

		// Ищем обработчик
		handler, exists := h.handlers[eventType]
		if !exists {
			h.logger.Warn("no handler for event", zap.String("event_type", eventType))
			session.MarkMessage(msg, "")
			continue
		}

		// Десериализуем событие
		event, err := deserializeEvent(eventType, msg.Value)
		if err != nil {
			h.logger.Error("failed to deserialize event",
				zap.String("event_type", eventType),
				zap.Error(err))
			session.MarkMessage(msg, "")
			continue
		}

		// Обрабатываем событие
		if err := handler.Handle(session.Context(), event); err != nil {
			h.logger.Error("failed to handle event",
				zap.String("event_type", eventType),
				zap.Error(err))
		}

		session.MarkMessage(msg, "")
	}
	return nil
}

// deserializeEvent - десериализует событие в нужный тип
func deserializeEvent(eventType string, data []byte) (interface{}, error) {
	// Здесь нужно реализовать десериализацию для каждого типа события
	// Для примера, возвращаем map
	var event map[string]interface{}
	if err := json.Unmarshal(data, &event); err != nil {
		return nil, err
	}
	return event, nil
}
