package auth

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/KuronekoServer/mediamtx-auth-server/internal/repository"
	"github.com/KuronekoServer/mediamtx-auth-server/internal/support"
)

// Handler はmediamtx認証APIのHTTPハンドラーです。
type Handler struct {
	service        *Service
	authLogs       *repository.AuthLogRepository
	logger         *support.Logger
	maxPayloadSize int64
}

// NewHandler はHandlerを作成します。
func NewHandler(service *Service, authLogs *repository.AuthLogRepository, logger *support.Logger, maxPayloadSize int64) *Handler {
	return &Handler{
		service:        service,
		authLogs:       authLogs,
		logger:         logger,
		maxPayloadSize: maxPayloadSize,
	}
}

type authResponse struct {
	OK      bool   `json:"ok"`
	Message string `json:"message"`
}

// ServeHTTP はPOST /auth リクエストを処理します。
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	gatewayIP := r.RemoteAddr
	// ポート番号を除去
	if idx := strings.LastIndex(gatewayIP, ":"); idx != -1 {
		gatewayIP = gatewayIP[:idx]
	}
	// IPv6の[]を除去
	gatewayIP = strings.Trim(gatewayIP, "[]")

	if r.Method != http.MethodPost {
		h.authLogs.Record(repository.AuthLogInput{
			IPAddress:  gatewayIP,
			GatewayIP:  strPtr(gatewayIP),
			StatusCode: http.StatusMethodNotAllowed,
			Success:    false,
			Reason:     "method_not_allowed",
		})
		w.WriteHeader(http.StatusMethodNotAllowed)
		json.NewEncoder(w).Encode(authResponse{false, "method not allowed"}) //nolint:errcheck
		return
	}

	// Content-Type確認
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if ct == "" || !strings.HasPrefix(ct, "application/json") {
		h.authLogs.Record(repository.AuthLogInput{
			IPAddress:  gatewayIP,
			GatewayIP:  strPtr(gatewayIP),
			StatusCode: http.StatusUnsupportedMediaType,
			Success:    false,
			Reason:     "unsupported_media_type",
			Details:    map[string]any{"content_type": ct},
		})
		w.WriteHeader(http.StatusUnsupportedMediaType)
		json.NewEncoder(w).Encode(authResponse{false, "unsupported media type"}) //nolint:errcheck
		return
	}

	// ボディ読み取り
	body, err := io.ReadAll(io.LimitReader(r.Body, h.maxPayloadSize+1))
	if err != nil {
		h.authLogs.Record(repository.AuthLogInput{
			IPAddress:  gatewayIP,
			GatewayIP:  strPtr(gatewayIP),
			StatusCode: http.StatusBadRequest,
			Success:    false,
			Reason:     "invalid_body",
		})
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(authResponse{false, "invalid body"}) //nolint:errcheck
		return
	}
	if int64(len(body)) > h.maxPayloadSize {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		json.NewEncoder(w).Encode(authResponse{false, "payload too large"}) //nolint:errcheck
		return
	}

	// JSON デコード
	var req AuthRequest
	if err := json.Unmarshal(body, &req); err != nil {
		h.logger.Warn("MediaMTX 認証: JSON デコードエラー", "error", err.Error())
		h.authLogs.Record(repository.AuthLogInput{
			IPAddress:  gatewayIP,
			GatewayIP:  strPtr(gatewayIP),
			StatusCode: http.StatusBadRequest,
			Success:    false,
			Reason:     "invalid_json",
			Details:    map[string]any{"decode_error": err.Error(), "body_length": len(body)},
		})
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(authResponse{false, "invalid json"}) //nolint:errcheck
		return
	}

	// 空のペイロードチェック
	if req.User == "" && req.Action == "" && req.Path == "" {
		h.authLogs.Record(repository.AuthLogInput{
			IPAddress:  gatewayIP,
			GatewayIP:  strPtr(gatewayIP),
			StatusCode: http.StatusBadRequest,
			Success:    false,
			Reason:     "invalid_payload",
			Details:    map[string]any{"body_length": len(body)},
		})
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(authResponse{false, "invalid json"}) //nolint:errcheck
		return
	}

	result := h.service.Authenticate(req, gatewayIP)
	w.WriteHeader(result.Status)
	json.NewEncoder(w).Encode(authResponse{result.OK, result.Message}) //nolint:errcheck
}
