package core

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// Stage 表示引擎操作阶段枚举。
type Stage int

const (
	StagePreparing Stage = iota
	StageAuthenticating
	StageMetadata
	StageLicensing
	StageDownloading
	StageProcessing
	StageVerifying
	StagePublishing
	StageInspecting
	StageCollecting
	StageRecovering
	StageRecoveringOracle
	StageValidatingModel
	StageBuildingModel
	StageDecrypting
)

// StageName 返回 JSON "stage" 字段使用的名称。
func StageName(s Stage) string {
	switch s {
	case StagePreparing:
		return "Preparing"
	case StageAuthenticating:
		return "Authenticating"
	case StageMetadata:
		return "Metadata"
	case StageLicensing:
		return "Licensing"
	case StageDownloading:
		return "Downloading"
	case StageProcessing:
		return "Processing"
	case StageVerifying:
		return "Verifying"
	case StagePublishing:
		return "Publishing"
	case StageInspecting:
		return "Inspecting"
	case StageCollecting:
		return "Collecting"
	case StageRecovering:
		return "Recovering"
	case StageRecoveringOracle:
		return "RecoveringOracle"
	case StageValidatingModel:
		return "ValidatingModel"
	case StageBuildingModel:
		return "BuildingModel"
	case StageDecrypting:
		return "Decrypting"
	default:
		return "Preparing"
	}
}

// StageLabel 返回面向用户的阶段说明。
func StageLabel(s Stage) string {
	switch s {
	case StagePreparing:
		return "Preparing resources"
	case StageAuthenticating:
		return "Authenticating account"
	case StageMetadata:
		return "Resolving application metadata"
	case StageLicensing:
		return "Acquiring free application license"
	case StageDownloading:
		return "Downloading package"
	case StageProcessing:
		return "Processing package"
	case StageVerifying:
		return "Verifying output"
	case StagePublishing:
		return "Publishing output"
	case StageInspecting:
		return "Checking FairPlay materials"
	case StageCollecting:
		return "Collecting enrollment materials"
	case StageRecovering:
		return "Recovering enrollment model"
	case StageRecoveringOracle:
		return "Deriving recovery data"
	case StageValidatingModel:
		return "Checking recovery model"
	case StageBuildingModel:
		return "Building enrollment model"
	case StageDecrypting:
		return "Decrypting IPA"
	default:
		return ""
	}
}

// Progress 表示一次进度上报。
type Progress struct {
	Stage     Stage
	Completed uint64
	Total     uint64
	HasTotal  bool
}

type ProgressObserver func(Progress)

type opShared struct {
	cancelled atomic.Bool
	observer  ProgressObserver

	mu              sync.Mutex
	cancelledLocked bool
	hooks           map[uint64]func()
	nextHook        uint64

	// 取消回调执行期间持有；Go 没有递归锁，这里用 owner goroutine 无锁化或只允许非重入 Remove/Add。
	// 若 hook 内调用 RemoveCancelHook 自身，cancel() 已在执行前将 hook 从 map 弹出，因此直接跳过等待即可。
	runningMu sync.Mutex
	doneCh    chan struct{}
}

// Operation 提供协作式取消、进度上报与取消回调（通过 context.Context 传递，符合 Go 习惯）。
type Operation struct {
	shared           *opShared
	transferIdentity string
}

type opContextKey struct{}

// NewOperation 创建一个新的 Operation。
func NewOperation(observer ProgressObserver) *Operation {
	return &Operation{
		shared: &opShared{
			observer: observer,
			hooks:    make(map[uint64]func()),
			nextHook: 1,
			doneCh:   make(chan struct{}),
		},
	}
}

// WithOperation 将 Operation 绑定到 context.Context。
func WithOperation(ctx context.Context, op *Operation) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, opContextKey{}, op)
}

// OperationFromContext 从 context.Context 读取当前绑定的 Operation（可能为 nil）。
func OperationFromContext(ctx context.Context) *Operation {
	if ctx == nil {
		return nil
	}
	op, _ := ctx.Value(opContextKey{}).(*Operation)
	return op
}

func (o *Operation) Cancel() {
	if o == nil || o.shared == nil {
		return
	}
	s := o.shared
	if s.cancelled.Swap(true) {
		return
	}
	close(s.doneCh)

	s.runningMu.Lock()
	defer s.runningMu.Unlock()

	s.mu.Lock()
	s.cancelledLocked = true
	tokens := make([]uint64, 0, len(s.hooks))
	for tok := range s.hooks {
		tokens = append(tokens, tok)
	}
	s.mu.Unlock()

	for _, tok := range tokens {
		s.mu.Lock()
		hook, ok := s.hooks[tok]
		if ok {
			delete(s.hooks, tok)
		}
		s.mu.Unlock()
		if ok && hook != nil {
			hook()
		}
	}
}

func (o *Operation) IsCancelled() bool {
	if o == nil || o.shared == nil {
		return false
	}
	return o.shared.cancelled.Load()
}

func (o *Operation) Done() <-chan struct{} {
	if o == nil || o.shared == nil {
		return nil
	}
	return o.shared.doneCh
}

func (o *Operation) Check() error {
	if o.IsCancelled() {
		return NewCancelledError()
	}
	return nil
}

func (o *Operation) Report(p Progress) {
	if o == nil || o.shared == nil || o.shared.observer == nil {
		return
	}
	o.shared.observer(p)
}

// AddCancelHook 注册取消回调；若已取消则同步执行一次。
func (o *Operation) AddCancelHook(hook func()) uint64 {
	if o == nil || o.shared == nil || hook == nil {
		return 0
	}
	s := o.shared
	s.mu.Lock()
	token := s.nextHook
	s.nextHook++
	runNow := s.cancelledLocked
	if !runNow {
		s.hooks[token] = hook
	}
	s.mu.Unlock()

	if runNow {
		s.runningMu.Lock()
		hook()
		s.runningMu.Unlock()
	}
	return token
}

// RemoveCancelHook 移除取消回调。
func (o *Operation) RemoveCancelHook(token uint64) {
	if o == nil || o.shared == nil || token == 0 {
		return
	}
	s := o.shared
	s.mu.Lock()
	delete(s.hooks, token)
	s.mu.Unlock()
}

// WaitRemoveCancelHook 移除取消回调，并在已取消时等待正在执行的取消回调完成（切勿在 hook 自身内调用）。
func (o *Operation) WaitRemoveCancelHook(token uint64) {
	if o == nil || o.shared == nil || token == 0 {
		return
	}
	o.RemoveCancelHook(token)
	if o.IsCancelled() {
		o.shared.runningMu.Lock()
		o.shared.runningMu.Unlock()
	}
}

func (o *Operation) TransferIdentity() (string, bool) {
	if o == nil || o.transferIdentity == "" {
		return "", false
	}
	return o.transferIdentity, true
}

func (o *Operation) WithTransferIdentity(identity string) *Operation {
	if o == nil {
		return nil
	}
	return &Operation{
		shared:           o.shared,
		transferIdentity: identity,
	}
}

// RunOperation 在绑定了该 Operation 的 context 下执行 work。
func (o *Operation) Run(ctx context.Context, work func(context.Context) error) error {
	if err := o.Check(); err != nil {
		return err
	}
	return work(WithOperation(ctx, o))
}

// --- context 快捷辅助 ---

func CheckOp(ctx context.Context) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return NewCancelledError()
		}
	}
	if op := OperationFromContext(ctx); op != nil {
		return op.Check()
	}
	return nil
}

func IsOpCancelled(ctx context.Context) bool {
	if ctx != nil && ctx.Err() != nil {
		return true
	}
	op := OperationFromContext(ctx)
	return op != nil && op.IsCancelled()
}

func ReportProgress(ctx context.Context, stage Stage, completed uint64, total *uint64) {
	op := OperationFromContext(ctx)
	if op == nil {
		return
	}
	p := Progress{Stage: stage, Completed: completed}
	if total != nil {
		p.Total = *total
		p.HasTotal = true
	}
	op.Report(p)
}

func EnterStage(ctx context.Context, stage Stage) error {
	if err := CheckOp(ctx); err != nil {
		return err
	}
	ReportProgress(ctx, stage, 0, nil)
	return nil
}

// Publish 在不绑定 Operation 的上下文中执行短发布事务，防止发布中途被取消。
func Publish(ctx context.Context, work func(context.Context) error) error {
	if err := CheckOp(ctx); err != nil {
		return err
	}
	ReportProgress(ctx, StagePublishing, 0, nil)
	return work(WithOperation(ctx, nil))
}

// Sleep 等待最多 duration；若取消或 ctx 结束则提前返回（不报错）。
func Sleep(ctx context.Context, duration time.Duration) {
	if duration <= 0 {
		return
	}
	timer := time.NewTimer(duration)
	defer timer.Stop()

	var opDone <-chan struct{}
	if op := OperationFromContext(ctx); op != nil {
		opDone = op.Done()
	}
	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}
	select {
	case <-timer.C:
	case <-opDone:
	case <-ctxDone:
	}
}

func TransferIdentityFromContext(ctx context.Context) (string, bool) {
	op := OperationFromContext(ctx)
	if op == nil {
		return "", false
	}
	return op.TransferIdentity()
}

func IsCancellation(err error) bool {
	return HasErrorKind(err, ErrorKindCancelled)
}

func NewCancelledError() *Error {
	return NewErrorKind(ErrorKindCancelled, "operation cancelled")
}
