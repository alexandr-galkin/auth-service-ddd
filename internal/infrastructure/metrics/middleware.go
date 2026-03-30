package metrics

import (
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
)

// MetricsMiddleware - middleware для сбора HTTP метрик
type MetricsMiddleware struct {
	metrics *Metrics
}

// NewMetricsMiddleware - создает новый middleware для метрик
func NewMetricsMiddleware(metrics *Metrics) *MetricsMiddleware {
	return &MetricsMiddleware{
		metrics: metrics,
	}
}

// Handle - middleware для сбора метрик
func (m *MetricsMiddleware) Handle() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Увеличиваем счетчик in-flight запросов
		m.metrics.HttpRequestsInFlight.Inc()
		defer m.metrics.HttpRequestsInFlight.Dec()

		start := time.Now()
		path := c.FullPath()
		if path == "" {
			path = c.Request.URL.Path
		}
		method := c.Request.Method

		// Обрабатываем запрос
		c.Next()

		// Собираем метрики после обработки
		duration := time.Since(start).Seconds()
		status := strconv.Itoa(c.Writer.Status())

		m.metrics.HttpRequestsTotal.WithLabelValues(method, path, status).Inc()
		m.metrics.HttpRequestDuration.WithLabelValues(method, path).Observe(duration)
	}
}
