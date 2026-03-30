package handlers

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	app "auth-service/internal/application/user"
	dom "auth-service/internal/domain/user"
	"auth-service/internal/infrastructure/api/dto"
	"auth-service/internal/infrastructure/auth/middleware"
)

type UserHandler struct {
	getUserUC    *app.GetUserUseCase
	updateUserUC *app.UpdateUserUseCase
	getUsersUC   *app.GetUsersUseCase
}

func NewUserHandler(
	getUserUC *app.GetUserUseCase,
	updateUserUC *app.UpdateUserUseCase,
	getUsersUC *app.GetUsersUseCase,
) *UserHandler {
	return &UserHandler{
		getUserUC:    getUserUC,
		updateUserUC: updateUserUC,
		getUsersUC:   getUsersUC,
	}
}

func (h *UserHandler) GetCurrentUser(c *gin.Context) {
	userID, ok := middleware.GetUserIDFromContext(c.Request.Context())
	if !ok {
		c.JSON(http.StatusUnauthorized, dto.ErrorResponse{
			Error: "unauthorized",
		})
		return
	}

	result, err := h.getUserUC.Execute(c.Request.Context(), app.GetUserCommand{
		UserID: userID,
	})
	if err != nil {
		if err == dom.ErrUserNotFound {
			c.JSON(http.StatusNotFound, dto.ErrorResponse{
				Error: "user not found",
			})
			return
		}
		c.JSON(http.StatusInternalServerError, dto.ErrorResponse{
			Error: "internal server error",
		})
		return
	}

	c.JSON(http.StatusOK, dto.UserInfo{
		ID:          result.ID,
		Email:       result.Email,
		Name:        result.Name,
		Role:        result.Role,
		Status:      result.Status,
		LastLoginAt: result.LastLoginAt,
		CreatedAt:   result.CreatedAt,
		UpdatedAt:   result.UpdatedAt,
	})
}

func (h *UserHandler) GetUserByID(c *gin.Context) {
	currentUserID, _ := middleware.GetUserIDFromContext(c.Request.Context())
	currentRole, _ := middleware.GetUserRoleFromContext(c.Request.Context())

	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, dto.ErrorResponse{
			Error: "invalid user id",
		})
		return
	}

	if currentUserID != id && currentRole != "admin" {
		c.JSON(http.StatusForbidden, dto.ErrorResponse{
			Error: "access denied",
		})
		return
	}

	result, err := h.getUserUC.Execute(c.Request.Context(), app.GetUserCommand{
		UserID: id,
	})
	if err != nil {
		if err == dom.ErrUserNotFound {
			c.JSON(http.StatusNotFound, dto.ErrorResponse{
				Error: "user not found",
			})
			return
		}
		c.JSON(http.StatusInternalServerError, dto.ErrorResponse{
			Error: "internal server error",
		})
		return
	}

	c.JSON(http.StatusOK, dto.UserInfo{
		ID:          result.ID,
		Email:       result.Email,
		Name:        result.Name,
		Role:        result.Role,
		Status:      result.Status,
		LastLoginAt: result.LastLoginAt,
		CreatedAt:   result.CreatedAt,
		UpdatedAt:   result.UpdatedAt,
	})
}

func (h *UserHandler) UpdateCurrentUser(c *gin.Context) {
	userID, ok := middleware.GetUserIDFromContext(c.Request.Context())
	if !ok {
		c.JSON(http.StatusUnauthorized, dto.ErrorResponse{
			Error: "unauthorized",
		})
		return
	}

	var req dto.UpdateUserRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, dto.ErrorResponse{
			Error:   "invalid request",
			Details: err.Error(),
		})
		return
	}

	cmd := app.UpdateUserCommand{
		UserID:      userID,
		PerformedBy: userID,
	}
	if req.Name != "" {
		cmd.Name = &req.Name
	}
	if req.Email != "" {
		cmd.Email = &req.Email
	}

	result, err := h.updateUserUC.Execute(c.Request.Context(), cmd)
	if err != nil {
		c.JSON(http.StatusInternalServerError, dto.ErrorResponse{
			Error: "internal server error",
		})
		return
	}

	if !result.Success {
		c.JSON(http.StatusBadRequest, dto.ErrorResponse{
			Error: result.Message,
		})
		return
	}

	c.JSON(http.StatusOK, result.User)
}

func (h *UserHandler) GetUsers(c *gin.Context) {
	currentRole, _ := middleware.GetUserRoleFromContext(c.Request.Context())
	if currentRole != "admin" {
		c.JSON(http.StatusForbidden, dto.ErrorResponse{
			Error: "admin access required",
		})
		return
	}

	var pagination dto.PaginationRequest
	if err := c.ShouldBindQuery(&pagination); err != nil {
		c.JSON(http.StatusBadRequest, dto.ErrorResponse{
			Error:   "invalid pagination",
			Details: err.Error(),
		})
		return
	}

	users, err := h.getUsersUC.Execute(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, dto.ErrorResponse{
			Error: "internal server error",
		})
		return
	}

	total := len(users)
	start := pagination.Offset
	end := pagination.Offset + pagination.GetLimit()

	if start > total {
		start = total
	}
	if end > total {
		end = total
	}

	paginatedUsers := users[start:end]

	response := make([]dto.UserInfo, len(paginatedUsers))
	for i, u := range paginatedUsers {
		response[i] = dto.UserInfo{
			ID:          u.ID,
			Email:       u.Email,
			Name:        u.Name,
			Role:        u.Role,
			Status:      u.Status,
			LastLoginAt: u.LastLoginAt,
			CreatedAt:   u.CreatedAt,
			UpdatedAt:   u.UpdatedAt,
		}
	}

	c.JSON(http.StatusOK, dto.UserListResponse{
		Users: response,
		Total: int64(total),
	})
}
