package session

import "time"

// SessionConfig - конфигурация сессии
type SessionConfig struct {
	DefaultDuration    time.Duration
	MaxDuration        time.Duration
	MaxSessionsPerUser int
	IdleTimeout        time.Duration // время бездействия
	ExtendOnActivity   bool          // продлевать при активности
}

// DefaultSessionConfig - конфигурация по умолчанию
func DefaultSessionConfig() SessionConfig {
	return SessionConfig{
		DefaultDuration:    24 * time.Hour,     // 24 часа
		MaxDuration:        7 * 24 * time.Hour, // 7 дней
		MaxSessionsPerUser: 5,                  // максимум 5 активных сессий
		IdleTimeout:        30 * time.Minute,   // 30 минут бездействия
		ExtendOnActivity:   true,               // продлевать при активности
	}
}
