package handlers

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"auth-service/internal/infrastructure/api/dto"
)

type HealthHandler struct {
	version   string
	startTime time.Time
}

func NewHealthHandler(version string) *HealthHandler {
	return &HealthHandler{
		version:   version,
		startTime: time.Now(),
	}
}

// Health - проверка здоровья сервиса
// @Summary Проверка здоровья
// @Tags Health
// @Produce json
// @Success 200 {object} dto.HealthResponse
// @Router /health [get]
func (h *HealthHandler) Health(c *gin.Context) {
	c.JSON(http.StatusOK, dto.HealthResponse{
		Status:    "healthy",
		Timestamp: time.Now(),
		Version:   h.version,
	})
}

// Readiness - проверка готовности сервиса
// @Summary Проверка готовности
// @Tags Health
// @Produce json
// @Success 200 {object} dto.HealthResponse
// @Router /ready [get]
func (h *HealthHandler) Readiness(c *gin.Context) {
	// Здесь можно проверить подключения к БД, Redis и т.д.
	c.JSON(http.StatusOK, dto.HealthResponse{
		Status:    "ready",
		Timestamp: time.Now(),
		Version:   h.version,
	})
}

// Live - проверка живости сервиса
// @Summary Проверка живости
// @Tags Health
// @Produce json
// @Success 200 {object} dto.HealthResponse
// @Router /live [get]
func (h *HealthHandler) Live(c *gin.Context) {
	c.JSON(http.StatusOK, dto.HealthResponse{
		Status:    "alive",
		Timestamp: time.Now(),
		Version:   h.version,
		Services: map[string]string{
			"uptime": time.Since(h.startTime).String(),
		},
	})
}
