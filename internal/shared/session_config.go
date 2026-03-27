package shared

import "time"

// SessionConfig - конфигурация сессий
type SessionConfig interface {
	DefaultDuration() time.Duration
	MaxDuration() time.Duration
	MaxSessionsPerUser() int
	IdleTimeout() time.Duration
	ExtendOnActivity() bool
}

type sessionConfig struct {
	defaultDuration    time.Duration
	maxDuration        time.Duration
	maxSessionsPerUser int
	idleTimeout        time.Duration
	extendOnActivity   bool
}

func DefaultSessionConfig() SessionConfig {
	return &sessionConfig{
		defaultDuration:    24 * time.Hour,
		maxDuration:        7 * 24 * time.Hour,
		maxSessionsPerUser: 5,
		idleTimeout:        30 * time.Minute,
		extendOnActivity:   true,
	}
}

func (c *sessionConfig) DefaultDuration() time.Duration {
	return c.defaultDuration
}

func (c *sessionConfig) MaxDuration() time.Duration {
	return c.maxDuration
}

func (c *sessionConfig) MaxSessionsPerUser() int {
	return c.maxSessionsPerUser
}

func (c *sessionConfig) IdleTimeout() time.Duration {
	return c.idleTimeout
}

func (c *sessionConfig) ExtendOnActivity() bool {
	return c.extendOnActivity
}
