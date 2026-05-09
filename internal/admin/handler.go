package admin

import (
	"bytes"
	"crypto/rand"
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/KuronekoServer/mediamtx-auth-server/internal/cache"
	"github.com/KuronekoServer/mediamtx-auth-server/internal/config"
	"github.com/KuronekoServer/mediamtx-auth-server/internal/repository"
	"github.com/KuronekoServer/mediamtx-auth-server/internal/support"
	"github.com/go-chi/chi/v5"
	"github.com/gorilla/sessions"
)

// Handler は管理画面のHTTPハンドラーです。
type Handler struct {
	cfg              *config.Config
	users            *repository.UserRepository
	ips              *repository.AllowedIPRepository
	permissions      *repository.PermissionRepository
	publishDeniedIPs *repository.PublishDeniedIPRepository
	authLogs         *repository.AuthLogRepository
	adminUsers       *repository.AdminUserRepository
	dashboard        *DashboardService
	adminUserSvc     *AdminUserService
	authSvc          *AuthService
	authCache        *cache.RedisAuthCache
	logger           *support.Logger
	tmpl             *template.Template
}

// NewHandler は管理画面ハンドラーを作成します。
func NewHandler(
	cfg *config.Config,
	users *repository.UserRepository,
	ips *repository.AllowedIPRepository,
	permissions *repository.PermissionRepository,
	publishDeniedIPs *repository.PublishDeniedIPRepository,
	authLogs *repository.AuthLogRepository,
	adminUsers *repository.AdminUserRepository,
	authCache *cache.RedisAuthCache,
	logger *support.Logger,
	tmpl *template.Template,
) *Handler {
	return &Handler{
		cfg:              cfg,
		users:            users,
		ips:              ips,
		permissions:      permissions,
		publishDeniedIPs: publishDeniedIPs,
		authLogs:         authLogs,
		adminUsers:       adminUsers,
		dashboard:        NewDashboardService(users, ips, permissions, publishDeniedIPs, logger, authCache),
		adminUserSvc:     NewAdminUserService(adminUsers, logger),
		authSvc:          NewAuthService(adminUsers, logger),
		authCache:        authCache,
		logger:           logger,
		tmpl:             tmpl,
	}
}

// RegisterRoutes はchiルーターにルートを登録します。
func (h *Handler) RegisterRoutes(r chi.Router) {
	r.Get("/login", h.handleLoginGet)
	r.Post("/login", h.handleLoginPost)
	r.Post("/logout", h.handleLogout)

	// 認証必須ルート
	r.Group(func(r chi.Router) {
		r.Use(h.requireAuth)
		r.Get("/", h.handleIndexGet)
		r.Post("/", h.handleIndexPost)
		r.Get("/admins", h.handleAdminsGet)
		r.Post("/admins", h.handleAdminsPost)
		r.Get("/logs", h.handleLogsGet)
		r.Post("/logs", h.handleLogsPost)
		r.Get("/logs/export", h.handleLogsExport)
		r.Get("/redis", h.handleRedisGet)
	})
}

// ============================================================
// ミドルウェア
// ============================================================

// requireAuth は認証済みユーザーのみアクセスを許可します。
func (h *Handler) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess := getSession(r, h.cfg.Admin.SessionName)
		adminID, ok := sess.Values[sessionKeyAdminID].(int64)
		if !ok || adminID == 0 {
			http.Redirect(w, r, "/admin/login", http.StatusFound)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ============================================================
// ログイン / ログアウト
// ============================================================

func (h *Handler) handleLoginGet(w http.ResponseWriter, r *http.Request) {
	sess := getSession(r, h.cfg.Admin.SessionName)
	// 既にログイン済みならリダイレクト
	if id, ok := sess.Values[sessionKeyAdminID].(int64); ok && id > 0 {
		http.Redirect(w, r, "/admin/", http.StatusFound)
		return
	}
	csrf := h.ensureCSRF(sess)
	sess.Save(r, w) //nolint:errcheck

	h.render(w, "login", map[string]any{
		"Title":     "管理者ログイン",
		"CSRFToken": csrf,
		"Errors":    []string{},
	})
}

func (h *Handler) handleLoginPost(w http.ResponseWriter, r *http.Request) {
	sess := getSession(r, h.cfg.Admin.SessionName)

	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	if !validateCSRF(sess, r.FormValue("csrf_token")) {
		h.logger.Warn("ログイン: CSRF検証失敗")
		http.Redirect(w, r, "/admin/login", http.StatusFound)
		return
	}

	username := r.FormValue("username")
	password := r.FormValue("password")
	otpCode := r.FormValue("otp_code")

	result := h.authSvc.AttemptLogin(username, password, otpCode)
	if !result.OK {
		csrf := h.ensureCSRF(sess)
		sess.Save(r, w) //nolint:errcheck
		h.render(w, "login", map[string]any{
			"Title":     "管理者ログイン",
			"CSRFToken": csrf,
			"Errors":    result.Messages,
		})
		return
	}

	// セッションを再生成してログイン情報を保存
	sess.Values[sessionKeyAdminID] = result.Admin.ID
	sess.Values[sessionKeyAdminUsername] = result.Admin.Username
	sess.Values[sessionKeyAuthenticatedAt] = time.Now().Unix()
	sess.Options.MaxAge = h.cfg.Admin.CookieLifetime
	sess.Save(r, w) //nolint:errcheck

	http.Redirect(w, r, "/admin/", http.StatusFound)
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	sess := getSession(r, h.cfg.Admin.SessionName)
	sess.Options.MaxAge = -1
	sess.Values = map[any]any{}
	sess.Save(r, w) //nolint:errcheck
	http.Redirect(w, r, "/admin/login", http.StatusFound)
}

// ============================================================
// MediaMTX ユーザー管理 (index)
// ============================================================

func (h *Handler) handleIndexGet(w http.ResponseWriter, r *http.Request) {
	sess := getSession(r, h.cfg.Admin.SessionName)
	success, errors := getFlashMessages(sess)
	csrf := h.ensureCSRF(sess)
	sess.Save(r, w) //nolint:errcheck

	allUsers, err := h.users.All()
	if err != nil {
		h.logger.Error("ユーザー一覧取得失敗", "error", err.Error())
		errors = append(errors, "ユーザー一覧の取得に失敗しました。")
	}

	var selectedUser *repository.User
	var selectedIPs, selectedDeniedIPs []string
	var selectedPerms []repository.Permission

	userIDStr := r.URL.Query().Get("user")
	if userIDStr != "" {
		userID, err := strconv.ParseInt(userIDStr, 10, 64)
		if err == nil {
			selectedUser, err = h.users.FindByID(userID)
			if err != nil || selectedUser == nil {
				errors = append(errors, "指定されたユーザーは存在しません。")
				selectedUser = nil
			}
		}
	}

	if selectedUser != nil {
		selectedIPs, _ = h.ips.ListByUser(selectedUser.ID)
		selectedDeniedIPs, _ = h.publishDeniedIPs.ListByUser(selectedUser.ID)
		selectedPerms, _ = h.permissions.ListByUser(selectedUser.ID)
	}

	h.render(w, "index", map[string]any{
		"Title":             "MediaMTX ユーザー管理",
		"NavActive":         "mediamtx",
		"Username":          sess.Values[sessionKeyAdminUsername],
		"CSRFToken":         csrf,
		"SuccessMessages":   success,
		"ErrorMessages":     errors,
		"Users":             allUsers,
		"SelectedUser":      selectedUser,
		"SelectedIPs":       strings.Join(selectedIPs, "\n"),
		"SelectedDeniedIPs": strings.Join(selectedDeniedIPs, "\n"),
		"SelectedPerms":     permissionsToText(selectedPerms),
		"AllowedActions":    allowedActions,
	})
}

func (h *Handler) handleIndexPost(w http.ResponseWriter, r *http.Request) {
	sess := getSession(r, h.cfg.Admin.SessionName)
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/admin/", http.StatusFound)
		return
	}

	if !validateCSRF(sess, r.FormValue("csrf_token")) {
		h.logger.Warn("インデックス: CSRF検証失敗")
		setFlash(sess, sessionKeyFlashError, []string{"リクエストが無効です。ページを再読み込みしてください。"})
		sess.Save(r, w) //nolint:errcheck
		http.Redirect(w, r, "/admin/", http.StatusFound)
		return
	}

	action := r.FormValue("action")
	userIDStr := r.FormValue("user_id")

	switch action {
	case "create_user":
		form := formToMap(r)
		result := h.dashboard.CreateUser(form)
		if result.OK {
			setFlash(sess, sessionKeyFlashSuccess, result.Messages)
			sess.Save(r, w) //nolint:errcheck
			redirect := "/admin/"
			if result.UserID != nil {
				redirect = fmt.Sprintf("/admin/?user=%d", *result.UserID)
			}
			http.Redirect(w, r, redirect, http.StatusFound)
		} else {
			setFlash(sess, sessionKeyFlashError, result.Messages)
			sess.Save(r, w) //nolint:errcheck
			http.Redirect(w, r, "/admin/", http.StatusFound)
		}

	case "update_user":
		userID, err := strconv.ParseInt(userIDStr, 10, 64)
		if err != nil {
			setFlash(sess, sessionKeyFlashError, []string{"対象ユーザーが見つかりません。"})
			sess.Save(r, w) //nolint:errcheck
			http.Redirect(w, r, "/admin/", http.StatusFound)
			return
		}
		form := formToMap(r)
		result := h.dashboard.UpdateUser(userID, form)
		if result.OK {
			setFlash(sess, sessionKeyFlashSuccess, result.Messages)
		} else {
			setFlash(sess, sessionKeyFlashError, result.Messages)
		}
		sess.Save(r, w) //nolint:errcheck
		http.Redirect(w, r, fmt.Sprintf("/admin/?user=%d", userID), http.StatusFound)

	case "delete_user":
		userID, err := strconv.ParseInt(userIDStr, 10, 64)
		if err != nil {
			setFlash(sess, sessionKeyFlashError, []string{"対象ユーザーが見つかりません。"})
			sess.Save(r, w) //nolint:errcheck
			http.Redirect(w, r, "/admin/", http.StatusFound)
			return
		}
		user, _ := h.users.FindByID(userID)
		if user == nil {
			setFlash(sess, sessionKeyFlashError, []string{"ユーザーが既に削除されています。"})
		} else {
			h.dashboard.DeleteUser(userID, user.Username)
			setFlash(sess, sessionKeyFlashSuccess, []string{"ユーザーを削除しました。"})
		}
		sess.Save(r, w) //nolint:errcheck
		http.Redirect(w, r, "/admin/", http.StatusFound)

	default:
		setFlash(sess, sessionKeyFlashError, []string{"不明なアクションです。"})
		sess.Save(r, w) //nolint:errcheck
		http.Redirect(w, r, "/admin/", http.StatusFound)
	}
}

// ============================================================
// 管理者アカウント管理 (admins)
// ============================================================

func (h *Handler) handleAdminsGet(w http.ResponseWriter, r *http.Request) {
	sess := getSession(r, h.cfg.Admin.SessionName)
	success, errors := getFlashMessages(sess)
	csrf := h.ensureCSRF(sess)

	admins, err := h.adminUserSvc.ListAdmins()
	if err != nil {
		errors = append(errors, "管理者一覧の取得に失敗しました。")
	}

	var selectedAdmin *repository.AdminUser
	var pendingOTPSecret string
	var pendingOTPURI string

	adminIDStr := r.URL.Query().Get("admin")
	if adminIDStr != "" {
		adminID, err := strconv.ParseInt(adminIDStr, 10, 64)
		if err == nil {
			selectedAdmin, _ = h.adminUsers.FindByID(adminID)
			if selectedAdmin == nil {
				errors = append(errors, "指定された管理者は存在しません。")
			}
		}
	}

	if selectedAdmin != nil {
		if secret, ok := getOTPSetup(sess, selectedAdmin.ID); ok {
			pendingOTPSecret = secret
			label := OTPLabel(h.cfg.Admin.OTPIssuer, selectedAdmin.Username)
			pendingOTPURI = h.adminUserSvc.BuildOtpAuthURI(label, h.cfg.Admin.OTPIssuer, secret)
		}
	}

	sess.Save(r, w) //nolint:errcheck

	h.render(w, "admins", map[string]any{
		"Title":            "管理者アカウント管理",
		"NavActive":        "admins",
		"Username":         sess.Values[sessionKeyAdminUsername],
		"CSRFToken":        csrf,
		"SuccessMessages":  success,
		"ErrorMessages":    errors,
		"Admins":           admins,
		"SelectedAdmin":    selectedAdmin,
		"PendingOTPSecret": pendingOTPSecret,
		"PendingOTPURI":    pendingOTPURI,
	})
}

func (h *Handler) handleAdminsPost(w http.ResponseWriter, r *http.Request) {
	sess := getSession(r, h.cfg.Admin.SessionName)
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/admin/admins", http.StatusFound)
		return
	}

	if !validateCSRF(sess, r.FormValue("csrf_token")) {
		h.logger.Warn("管理者管理: CSRF検証失敗")
		setFlash(sess, sessionKeyFlashError, []string{"リクエストが無効です。ページを再読み込みしてください。"})
		sess.Save(r, w) //nolint:errcheck
		http.Redirect(w, r, "/admin/admins", http.StatusFound)
		return
	}

	action := r.FormValue("action")
	adminIDStr := r.FormValue("admin_id")
	var adminID int64
	if adminIDStr != "" {
		adminID, _ = strconv.ParseInt(adminIDStr, 10, 64)
	}

	switch action {
	case "create_admin":
		result := h.adminUserSvc.CreateAdmin(formToMap(r))
		if result.OK {
			setFlash(sess, sessionKeyFlashSuccess, result.Messages)
		} else {
			setFlash(sess, sessionKeyFlashError, result.Messages)
		}
		sess.Save(r, w) //nolint:errcheck
		http.Redirect(w, r, "/admin/admins", http.StatusFound)

	case "reset_password":
		if adminID == 0 {
			setFlash(sess, sessionKeyFlashError, []string{"対象の管理者が指定されていません。"})
			sess.Save(r, w) //nolint:errcheck
			http.Redirect(w, r, "/admin/admins", http.StatusFound)
			return
		}
		result := h.adminUserSvc.ResetPassword(adminID, formToMap(r))
		if result.OK {
			setFlash(sess, sessionKeyFlashSuccess, result.Messages)
		} else {
			setFlash(sess, sessionKeyFlashError, result.Messages)
		}
		sess.Save(r, w) //nolint:errcheck
		http.Redirect(w, r, fmt.Sprintf("/admin/admins?admin=%d", adminID), http.StatusFound)

	case "start_otp":
		if adminID == 0 {
			setFlash(sess, sessionKeyFlashError, []string{"対象の管理者が指定されていません。"})
			sess.Save(r, w) //nolint:errcheck
			http.Redirect(w, r, "/admin/admins", http.StatusFound)
			return
		}
		secret, err := h.adminUserSvc.GenerateOTPSecret()
		if err != nil {
			setFlash(sess, sessionKeyFlashError, []string{"OTPシークレットの生成に失敗しました。"})
		} else {
			setOTPSetup(sess, adminID, secret)
			setFlash(sess, sessionKeyFlashSuccess, []string{"OTP セットアップを開始しました。認証アプリに登録し、コードを入力してください。"})
		}
		sess.Save(r, w) //nolint:errcheck
		http.Redirect(w, r, fmt.Sprintf("/admin/admins?admin=%d", adminID), http.StatusFound)

	case "cancel_otp":
		if adminID > 0 {
			clearOTPSetup(sess, adminID)
			setFlash(sess, sessionKeyFlashSuccess, []string{"OTP セットアップをキャンセルしました。"})
		}
		sess.Save(r, w) //nolint:errcheck
		redirect := "/admin/admins"
		if adminID > 0 {
			redirect = fmt.Sprintf("/admin/admins?admin=%d", adminID)
		}
		http.Redirect(w, r, redirect, http.StatusFound)

	case "confirm_otp":
		if adminID == 0 {
			setFlash(sess, sessionKeyFlashError, []string{"対象の管理者が指定されていません。"})
			sess.Save(r, w) //nolint:errcheck
			http.Redirect(w, r, "/admin/admins", http.StatusFound)
			return
		}
		secret, ok := getOTPSetup(sess, adminID)
		if !ok {
			setFlash(sess, sessionKeyFlashError, []string{"OTP セットアップ情報が見つかりません。再度やり直してください。"})
			sess.Save(r, w) //nolint:errcheck
			http.Redirect(w, r, fmt.Sprintf("/admin/admins?admin=%d", adminID), http.StatusFound)
			return
		}
		code := r.FormValue("otp_code")
		result := h.adminUserSvc.VerifyAndEnableOTP(adminID, secret, code)
		if result.OK {
			clearOTPSetup(sess, adminID)
			setFlash(sess, sessionKeyFlashSuccess, result.Messages)
		} else {
			setFlash(sess, sessionKeyFlashError, result.Messages)
		}
		sess.Save(r, w) //nolint:errcheck
		http.Redirect(w, r, fmt.Sprintf("/admin/admins?admin=%d", adminID), http.StatusFound)

	case "disable_otp":
		if adminID == 0 {
			setFlash(sess, sessionKeyFlashError, []string{"対象の管理者が指定されていません。"})
			sess.Save(r, w) //nolint:errcheck
			http.Redirect(w, r, "/admin/admins", http.StatusFound)
			return
		}
		clearOTPSetup(sess, adminID)
		result := h.adminUserSvc.DisableOTP(adminID)
		if result.OK {
			setFlash(sess, sessionKeyFlashSuccess, result.Messages)
		} else {
			setFlash(sess, sessionKeyFlashError, result.Messages)
		}
		sess.Save(r, w) //nolint:errcheck
		http.Redirect(w, r, fmt.Sprintf("/admin/admins?admin=%d", adminID), http.StatusFound)

	default:
		setFlash(sess, sessionKeyFlashError, []string{"不明な操作です。"})
		sess.Save(r, w) //nolint:errcheck
		http.Redirect(w, r, "/admin/admins", http.StatusFound)
	}
}

// ============================================================
// 認証ログ
// ============================================================

func (h *Handler) handleLogsGet(w http.ResponseWriter, r *http.Request) {
	sess := getSession(r, h.cfg.Admin.SessionName)
	success, errors := getFlashMessages(sess)
	csrf := h.ensureCSRF(sess)
	sess.Save(r, w) //nolint:errcheck

	q := r.URL.Query()
	usernameFilter := strings.TrimSpace(q.Get("username"))
	resultFilter := q.Get("result")
	periodFilter := q.Get("period")
	actionFilter := strings.TrimSpace(q.Get("action"))
	pathFilter := strings.TrimSpace(q.Get("path"))
	serverIPFilter := strings.TrimSpace(q.Get("server_ip"))
	pageStr := q.Get("page")

	if resultFilter == "" {
		resultFilter = "all"
	}
	if periodFilter == "" {
		periodFilter = "24h"
	}

	allowed := map[string]bool{"all": true, "success": true, "failure": true}
	if !allowed[resultFilter] {
		resultFilter = "all"
	}
	allowedPeriods := map[string]bool{"1h": true, "24h": true, "7d": true, "30d": true, "90d": true, "all": true}
	if !allowedPeriods[periodFilter] {
		periodFilter = "24h"
	}

	page, _ := strconv.Atoi(pageStr)
	if page < 1 {
		page = 1
	}

	filter := repository.LogFilter{
		Username:  usernameFilter,
		Action:    actionFilter,
		Path:      pathFilter,
		GatewayIP: serverIPFilter,
	}
	switch resultFilter {
	case "success":
		t := true
		filter.Success = &t
	case "failure":
		f := false
		filter.Success = &f
	}
	filter.Since = parsePeriod(periodFilter)

	const perPage = 50
	total, err := h.authLogs.Count(filter)
	if err != nil {
		h.logger.Error("ログ件数取得失敗", "error", err.Error())
		errors = append(errors, "ログ件数の取得に失敗しました。")
	}

	totalPages := (total + perPage - 1) / perPage
	if totalPages < 1 {
		totalPages = 1
	}
	if page > totalPages {
		page = totalPages
	}
	offset := (page - 1) * perPage

	logs, err := h.authLogs.FindRecent(filter, perPage, offset)
	if err != nil {
		h.logger.Error("ログ取得失敗", "error", err.Error())
		errors = append(errors, "ログの取得に失敗しました。")
	}

	h.render(w, "logs", map[string]any{
		"Title":           "認証ログ",
		"NavActive":       "logs",
		"Username":        sess.Values[sessionKeyAdminUsername],
		"CSRFToken":       csrf,
		"SuccessMessages": success,
		"ErrorMessages":   errors,
		"Logs":            logs,
		"Filter": map[string]string{
			"username":  usernameFilter,
			"result":    resultFilter,
			"period":    periodFilter,
			"action":    actionFilter,
			"path":      pathFilter,
			"server_ip": serverIPFilter,
		},
		"Page":         page,
		"TotalPages":   totalPages,
		"Total":        total,
		"ReasonLabels": reasonLabels(),
	})
}

func (h *Handler) handleLogsPost(w http.ResponseWriter, r *http.Request) {
	sess := getSession(r, h.cfg.Admin.SessionName)
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/admin/logs", http.StatusFound)
		return
	}

	if !validateCSRF(sess, r.FormValue("csrf_token")) {
		setFlash(sess, sessionKeyFlashError, []string{"リクエストが無効です。"})
		sess.Save(r, w) //nolint:errcheck
		http.Redirect(w, r, "/admin/logs", http.StatusFound)
		return
	}

	if r.FormValue("action") == "purge_logs" {
		days, _ := strconv.Atoi(r.FormValue("purge_days"))
		allowed := map[int]bool{7: true, 30: true, 90: true, 180: true}
		if !allowed[days] {
			days = 30
		}
		threshold := time.Now().AddDate(0, 0, -days)
		deleted, err := h.authLogs.PruneOlderThan(threshold)
		if err != nil {
			h.logger.Error("ログ削除失敗", "error", err.Error())
			setFlash(sess, sessionKeyFlashError, []string{"ログの削除に失敗しました。"})
		} else {
			setFlash(sess, sessionKeyFlashSuccess, []string{fmt.Sprintf("認証ログを %d 件削除しました。", deleted)})
		}
	}

	sess.Save(r, w) //nolint:errcheck
	http.Redirect(w, r, "/admin/logs", http.StatusFound)
}

func (h *Handler) handleLogsExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	usernameFilter := strings.TrimSpace(q.Get("username"))
	resultFilter := q.Get("result")
	periodFilter := q.Get("period")
	actionFilter := strings.TrimSpace(q.Get("action"))
	pathFilter := strings.TrimSpace(q.Get("path"))
	serverIPFilter := strings.TrimSpace(q.Get("server_ip"))
	limitStr := q.Get("limit")
	limit, _ := strconv.Atoi(limitStr)
	if limit <= 0 {
		limit = 5000
	}
	if limit > 20000 {
		limit = 20000
	}

	filter := repository.LogFilter{
		Username:  usernameFilter,
		Action:    actionFilter,
		Path:      pathFilter,
		GatewayIP: serverIPFilter,
	}
	switch resultFilter {
	case "success":
		t := true
		filter.Success = &t
	case "failure":
		f := false
		filter.Success = &f
	}
	filter.Since = parsePeriod(periodFilter)

	logs, err := h.authLogs.FindRecent(filter, limit, 0)
	if err != nil {
		http.Error(w, "ログの取得に失敗しました。", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"auth_logs_%s.csv\"", time.Now().Format("20060102_150405")))
	// BOM for Excel
	w.Write([]byte("\xEF\xBB\xBF")) //nolint:errcheck

	cw := csv.NewWriter(w)
	cw.Write([]string{"ID", "要求ユーザー名", "解決ユーザー名", "ユーザーID", "アクション", "パス", "IPアドレス", "ゲートウェイIP", "ステータス", "成功", "理由", "詳細", "発生日時"}) //nolint:errcheck
	rl := reasonLabels()
	for _, l := range logs {
		resolved := ""
		if l.ResolvedUsername != nil {
			resolved = *l.ResolvedUsername
		}
		userID := ""
		if l.UserID != nil {
			userID = strconv.FormatInt(*l.UserID, 10)
		}
		gatewayIP := ""
		if l.GatewayIP != nil {
			gatewayIP = *l.GatewayIP
		}
		details := ""
		if l.Details != nil {
			details = *l.Details
		}
		success := "失敗"
		if l.Success {
			success = "成功"
		}
		reason := l.Reason
		if label, ok := rl[l.Reason]; ok {
			reason = label
		}
		cw.Write([]string{ //nolint:errcheck
			strconv.FormatInt(l.ID, 10),
			l.RequestedUsername,
			resolved,
			userID,
			l.Action,
			l.Path,
			l.IPAddress,
			gatewayIP,
			strconv.Itoa(l.StatusCode),
			success,
			reason,
			details,
			l.OccurredAt.Format("2006-01-02 15:04:05"),
		})
	}
	cw.Flush()
}

// ============================================================
// Redis 確認
// ============================================================

func (h *Handler) handleRedisGet(w http.ResponseWriter, r *http.Request) {
	sess := getSession(r, h.cfg.Admin.SessionName)
	success, errors := getFlashMessages(sess)
	sess.Save(r, w) //nolint:errcheck

	diag := cache.Diagnose(h.cfg)

	if diag.Message != "" {
		if diag.PingOK && diag.WriteOK {
			success = append(success, diag.Message)
		} else if diag.Message != "Redis キャッシュは無効です。" {
			errors = append(errors, diag.Message)
		}
	}

	h.render(w, "redis", map[string]any{
		"Title":           "Redis 接続確認",
		"NavActive":       "redis",
		"Username":        sess.Values[sessionKeyAdminUsername],
		"SuccessMessages": success,
		"ErrorMessages":   errors,
		"Diag":            diag,
	})
}

// ============================================================
// ヘルパー
// ============================================================

// render はテンプレートをレンダリングしてレスポンスを書き込みます。
func (h *Handler) render(w http.ResponseWriter, name string, data map[string]any) {
	var buf bytes.Buffer
	if err := h.tmpl.ExecuteTemplate(&buf, name, data); err != nil {
		h.logger.Error("テンプレートレンダリング失敗", "template", name, "error", err.Error())
		http.Error(w, "内部エラー", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(buf.Bytes()) //nolint:errcheck
}

// ensureCSRF はCSRFトークンを取得または生成します。
func (h *Handler) ensureCSRF(sess *sessions.Session) string {
	token := getCSRFToken(sess)
	if token == "" {
		b := make([]byte, 32)
		rand.Read(b) //nolint:errcheck
		token = hex.EncodeToString(b)
		setCSRFToken(sess, token)
	}
	return token
}

func formToMap(r *http.Request) map[string]string {
	m := make(map[string]string)
	for k, v := range r.Form {
		if len(v) > 0 {
			m[k] = v[0]
		}
	}
	return m
}

func permissionsToText(perms []repository.Permission) string {
	var lines []string
	for _, p := range perms {
		path := p.Path
		if p.IsRegex {
			path = "~" + path
		}
		if path == "" {
			lines = append(lines, p.Action)
		} else {
			lines = append(lines, p.Action+","+path)
		}
	}
	return strings.Join(lines, "\n")
}

func parsePeriod(period string) *time.Time {
	now := time.Now()
	var t time.Time
	switch period {
	case "1h":
		t = now.Add(-1 * time.Hour)
	case "24h":
		t = now.Add(-24 * time.Hour)
	case "7d":
		t = now.Add(-7 * 24 * time.Hour)
	case "30d":
		t = now.Add(-30 * 24 * time.Hour)
	case "90d":
		t = now.Add(-90 * 24 * time.Hour)
	default:
		return nil
	}
	return &t
}

func reasonLabels() map[string]string {
	return map[string]string{
		"success":                "成功",
		"missing_action":         "action 欠落",
		"invalid_json":           "JSON エラー",
		"invalid_payload":        "ペイロード不正",
		"invalid_body":           "本文読み取り失敗",
		"user_not_found":         "ユーザー不明",
		"invalid_password":       "パスワード不一致",
		"ip_not_allowed":         "IP 拒否",
		"publish_ip_denied":      "publish IP 拒否",
		"exclusive_path_denied":  "専用パス拒否",
		"permission_denied":      "権限拒否",
		"server_error":           "内部エラー",
		"method_not_allowed":     "メソッド不正",
		"unsupported_media_type": "メディアタイプ不正",
	}
}
