package core

import (
	"errors"
	"time"
)

var (
	// ErrNotRunning 表示内核尚未启动，用于阻止需要运行态上下文的控制操作。
	ErrNotRunning = errors.New("core is not running")
	// ErrAlreadyRunning 表示内核已在运行，避免重复拉起导致端口或 TUN 冲突。
	ErrAlreadyRunning = errors.New("core is already running")
	// ErrGroupNotFound 表示目标策略组不存在，用于区分配置缺失与协议不支持。
	ErrGroupNotFound = errors.New("policy group not found")
	// ErrOutboundNotFound 表示目标出站节点不存在，便于上层精准反馈配置或选择错误。
	ErrOutboundNotFound = errors.New("outbound not found")
	// ErrNotSelectable 表示目标策略组不支持手动切换节点（如 urltest 自动组）。
	ErrNotSelectable = errors.New("policy group is not selectable")
	// ErrInvalidMode 表示目标出站模式不在当前配置声明的模式列表中。
	ErrInvalidMode = errors.New("invalid outbound mode")
	// ErrInvalidTarget 表示路由诊断目标地址、端口或协议参数非法。
	ErrInvalidTarget = errors.New("invalid route match target")
)

// Status 描述 Core 当前的运行态快照，供 GUI 与 Helper IPC 统一展示状态。
type Status struct {
	Running       bool      `json:"running"`
	Mode          string    `json:"mode"`
	Modes         []string  `json:"modes"`
	TUNEnabled    bool      `json:"tun_enabled"`
	ActiveProfile string    `json:"active_profile"`
	StartedAt     time.Time `json:"started_at"`
	LastError     string    `json:"last_error"`
}

// PolicyGroupInfo 描述单个策略组的当前选路与延迟缓存，供上层渲染节点列表。
type PolicyGroupInfo struct {
	Tag    string            `json:"tag"`
	Type   string            `json:"type"`
	Now    string            `json:"now"`
	All    []string          `json:"all"`
	Delays map[string]uint16 `json:"delays"`
}
