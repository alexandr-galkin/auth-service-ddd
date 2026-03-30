package kafka

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/IBM/sarama"
	"go.uber.org/zap"
)

// KafkaEventBus - реализация EventBus для Kafka
type KafkaEventBus struct {
	producer sarama.SyncProducer
	consumer sarama.Consumer
	topic    string
	logger   *zap.Logger
}

// KafkaEventBusConfig - конфигурация Kafka
type KafkaEventBusConfig struct {
	Brokers []string
	Topic   string
	Version string
}

// NewKafkaEventBus - создает новый Kafka EventBus
func NewKafkaEventBus(config KafkaEventBusConfig, logger *zap.Logger) (*KafkaEventBus, error) {
	// Настройка конфигурации Kafka
	kafkaConfig := sarama.NewConfig()
	kafkaConfig.Producer.Return.Successes = true
	kafkaConfig.Producer.RequiredAcks = sarama.WaitForAll
	kafkaConfig.Producer.Retry.Max = 3
	kafkaConfig.Version = sarama.V2_6_0_0

	// Создаем продюсера
	producer, err := sarama.NewSyncProducer(config.Brokers, kafkaConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create Kafka producer: %w", err)
	}

	// Создаем консьюмера
	consumer, err := sarama.NewConsumer(config.Brokers, kafkaConfig)
	if err != nil {
		producer.Close()
		return nil, fmt.Errorf("failed to create Kafka consumer: %w", err)
	}

	return &KafkaEventBus{
		producer: producer,
		consumer: consumer,
		topic:    config.Topic,
		logger:   logger,
	}, nil
}

// Publish - публикует событие в Kafka
func (b *KafkaEventBus) Publish(ctx context.Context, event interface{}) error {
	// Сериализуем событие в JSON
	data, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("failed to marshal event: %w", err)
	}

	// Создаем сообщение
	msg := &sarama.ProducerMessage{
		Topic: b.topic,
		Value: sarama.ByteEncoder(data),
		Headers: []sarama.RecordHeader{
			{
				Key:   []byte("event_type"),
				Value: []byte(getEventName(event)),
			},
			{
				Key:   []byte("timestamp"),
				Value: []byte(time.Now().Format(time.RFC3339)),
			},
		},
	}

	// Отправляем сообщение
	partition, offset, err := b.producer.SendMessage(msg)
	if err != nil {
		b.logger.Error("failed to publish event",
			zap.String("event_type", getEventName(event)),
			zap.Error(err))
		return fmt.Errorf("failed to publish event: %w", err)
	}

	b.logger.Debug("event published",
		zap.String("event_type", getEventName(event)),
		zap.Int32("partition", partition),
		zap.Int64("offset", offset))

	return nil
}

// Close - закрывает соединения с Kafka
func (b *KafkaEventBus) Close() error {
	if err := b.producer.Close(); err != nil {
		return fmt.Errorf("failed to close producer: %w", err)
	}
	if err := b.consumer.Close(); err != nil {
		return fmt.Errorf("failed to close consumer: %w", err)
	}
	return nil
}

// getEventName - получает имя события
func getEventName(event interface{}) string {
	switch e := event.(type) {
	case interface{ EventName() string }:
		return e.EventName()
	default:
		return fmt.Sprintf("%T", event)
	}
}
