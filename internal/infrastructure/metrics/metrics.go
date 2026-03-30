package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// Metrics - структура для хранения всех метрик
type Metrics struct {
	// HTTP метрики
	HttpRequestsTotal    *prometheus.CounterVec
	HttpRequestDuration  *prometheus.HistogramVec
	HttpRequestsInFlight prometheus.Gauge

	// Auth метрики
	LoginTotal        *prometheus.CounterVec
	RegisterTotal     *prometheus.CounterVec
	LogoutTotal       *prometheus.CounterVec
	RefreshTokenTotal *prometheus.CounterVec

	// User метрики
	UsersTotal    prometheus.Gauge
	UsersActive   prometheus.Gauge
	UsersPending  prometheus.Gauge
	UsersDisabled prometheus.Gauge
	UsersBanned   prometheus.Gauge

	// Session метрики
	SessionsTotal   prometheus.Gauge
	SessionsActive  prometheus.Gauge
	SessionsExpired *prometheus.CounterVec

	// Token метрики
	TokenIssuedTotal      *prometheus.CounterVec
	TokenRevokedTotal     *prometheus.CounterVec
	TokenBlacklistedTotal *prometheus.CounterVec

	// Database метрики
	DBQueryDuration *prometheus.HistogramVec
	DBErrorsTotal   *prometheus.CounterVec

	// Redis метрики
	RedisQueryDuration *prometheus.HistogramVec
	RedisErrorsTotal   *prometheus.CounterVec
}

// NewMetrics - создает новый экземпляр метрик
func NewMetrics() *Metrics {
	return &Metrics{
		// HTTP метрики
		HttpRequestsTotal: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "http_requests_total",
				Help: "Total number of HTTP requests",
			},
			[]string{"method", "path", "status"},
		),
		HttpRequestDuration: promauto.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "http_request_duration_seconds",
				Help:    "Duration of HTTP requests",
				Buckets: prometheus.DefBuckets,
			},
			[]string{"method", "path"},
		),
		HttpRequestsInFlight: promauto.NewGauge(
			prometheus.GaugeOpts{
				Name: "http_requests_in_flight",
				Help: "Current number of HTTP requests being processed",
			},
		),

		// Auth метрики
		LoginTotal: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "auth_login_total",
				Help: "Total number of login attempts",
			},
			[]string{"status"}, // success, failure
		),
		RegisterTotal: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "auth_register_total",
				Help: "Total number of registration attempts",
			},
			[]string{"status"},
		),
		LogoutTotal: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "auth_logout_total",
				Help: "Total number of logout attempts",
			},
			[]string{"status"},
		),
		RefreshTokenTotal: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "auth_refresh_token_total",
				Help: "Total number of token refresh attempts",
			},
			[]string{"status"},
		),

		// User метрики
		UsersTotal: promauto.NewGauge(
			prometheus.GaugeOpts{
				Name: "users_total",
				Help: "Total number of users",
			},
		),
		UsersActive: promauto.NewGauge(
			prometheus.GaugeOpts{
				Name: "users_active",
				Help: "Number of active users",
			},
		),
		UsersPending: promauto.NewGauge(
			prometheus.GaugeOpts{
				Name: "users_pending",
				Help: "Number of pending users",
			},
		),
		UsersDisabled: promauto.NewGauge(
			prometheus.GaugeOpts{
				Name: "users_disabled",
				Help: "Number of disabled users",
			},
		),
		UsersBanned: promauto.NewGauge(
			prometheus.GaugeOpts{
				Name: "users_banned",
				Help: "Number of banned users",
			},
		),

		// Session метрики
		SessionsTotal: promauto.NewGauge(
			prometheus.GaugeOpts{
				Name: "sessions_total",
				Help: "Total number of sessions",
			},
		),
		SessionsActive: promauto.NewGauge(
			prometheus.GaugeOpts{
				Name: "sessions_active",
				Help: "Number of active sessions",
			},
		),
		SessionsExpired: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "sessions_expired_total",
				Help: "Total number of expired sessions",
			},
			[]string{"reason"},
		),

		// Token метрики
		TokenIssuedTotal: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "token_issued_total",
				Help: "Total number of tokens issued",
			},
			[]string{"type"}, // access, refresh
		),
		TokenRevokedTotal: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "token_revoked_total",
				Help: "Total number of tokens revoked",
			},
			[]string{"type"},
		),
		TokenBlacklistedTotal: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "token_blacklisted_total",
				Help: "Total number of blacklisted tokens",
			},
			[]string{"type"},
		),

		// Database метрики
		DBQueryDuration: promauto.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "db_query_duration_seconds",
				Help:    "Duration of database queries",
				Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1},
			},
			[]string{"query", "table"},
		),
		DBErrorsTotal: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "db_errors_total",
				Help: "Total number of database errors",
			},
			[]string{"query", "table", "error"},
		),

		// Redis метрики
		RedisQueryDuration: promauto.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "redis_query_duration_seconds",
				Help:    "Duration of Redis queries",
				Buckets: []float64{0.0001, 0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1},
			},
			[]string{"command"},
		),
		RedisErrorsTotal: promauto.NewCounterVec(
			prometheus.CounterOpts{
				Name: "redis_errors_total",
				Help: "Total number of Redis errors",
			},
			[]string{"command", "error"},
		),
	}
}
