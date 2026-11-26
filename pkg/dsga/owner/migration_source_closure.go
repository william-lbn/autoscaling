package owner

import (
	"context"
	"errors"
	"fmt"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/pgexec"
	"github.com/neondatabase/autoscaling/pkg/dsga/vmguard"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	"reflect"
	"time"
)

var ErrMigrationSourcePending = errors.New("original migration source seal or target handoff remains unconfirmed")

// 关闭恢复的显示事实，不是新的资源、路由或目标执行许可。
type MigrationSourceClosureState struct {
	Migration    vmv1.DSGAObjectReference
	Instance     control.Instance
	OwnerEpoch   control.Uint64
	Progress     pgexec.Progress
	SourceSealed bool
}

// AdvanceMigrationSourceClosure只在原Session的Lease→VM→Lease范围消费原
// source seal；无需SQL/Root仍在线，也不创建第二Owner/Operation或回源实例。
// SourceExit已存在后只读等待target专属handoff；绝不调用AuthorizeMigrationTarget。
func (session *Session) AdvanceMigrationSourceClosure(ctx context.Context, core coreclient.CoreV1Interface, originalPodUID string) (MigrationSourceClosureState, bool, error) {
	out := MigrationSourceClosureState{Progress: pgexec.AwaitingFact}
	if session == nil || session.store == nil || session.ctx == nil {
		return out, false, ErrLeadershipLost
	}
	if core == nil || control.ValidateID(originalPodUID, "original source Runner Pod UID") != nil {
		return out, false, fmt.Errorf("fixed source recovery clients and Pod UID required")
	}
	callCtx, cancel := session.coupledContext(ctx)
	defer cancel()
	callCtx, boundCancel := context.WithTimeout(callCtx, 12*time.Second)
	defer boundCancel()
	snapshot, err := session.checkSnapshot(callCtx)
	if err != nil {
		return out, false, err
	}
	m := snapshot.State()
	op := m.Migration
	if op == nil || op.SourceNoResumeIntentSequence == 0 {
		return out, false, nil
	}
	out.Migration, out.Instance, out.OwnerEpoch = op.Migration, op.Source.PG, session.Actor().Epoch
	if op.Source.RunnerPod.UID != originalPodUID {
		return out, true, ErrMigrationSourcePending
	}
	if op.SourceExit != nil {
		out.SourceSealed = true
		out.Progress = pgexec.ExternalStep
		return out, true, nil
	}
	if op.SourceRouteClosureSHA256 == "" || op.Target == nil || op.TargetHold == nil {
		return out, true, ErrMigrationSourcePending
	}
	ref := budget.ObjectRef{Name: op.Source.Birth.Name, UID: op.Source.Birth.UID}
	cm, err := core.ConfigMaps(session.binding.Namespace).Get(callCtx, ref.Name, metav1.GetOptions{})
	if err != nil {
		return out, true, err
	}
	born, birthRef, err := vmguard.InspectBirthForExit(cm, session.binding, &ref)
	if err != nil {
		return out, true, err
	}
	if born.Identity.RunnerPodUID != originalPodUID || born.Identity.NodeUID != op.Source.Node.UID {
		return out, true, ErrMigrationSourcePending
	}
	seal, err := vmguard.ReadMigrationSourceSeal(callCtx, core, session.binding, born, birthRef, op.Migration)
	if err != nil {
		return out, true, err
	}
	evidence, err := seal.JournalEvidence(*op)
	if err != nil {
		return out, true, err
	}
	// 读取源期间Owner/Operation可前进；无关对象RV不构成新许可，原迁移完整
	// 内容或原Owner改变则保持unknown。真正写入仍由原Store同VM UID/RV CAS。
	current, err := session.checkSnapshot(callCtx)
	if err != nil {
		return out, true, err
	}
	if !reflect.DeepEqual(current.State().Migration, op) {
		return out, true, ErrMigrationSourcePending
	}
	next, err := session.store.SealMigrationSourceExit(callCtx, current, session.Actor(), op.Migration.UID, evidence)
	if err != nil {
		return out, true, err
	}
	if next.State().Migration == nil || next.State().Migration.SourceExit == nil || *next.State().Migration.SourceExit != evidence {
		return out, true, ErrMigrationSourcePending
	}
	out.SourceSealed = true
	out.Progress = pgexec.Recorded
	return out, true, nil
}

// 长驻关闭恢复在旧PG/Root/CPU的出生与连接检查之前运行。API/丢回复未知保留
// 原NoResume和双端持有，继续同ID读取，不生成新Begin/新目标或改变原floor。
func (session *Session) RunMigrationSourceClosure(ctx context.Context, core coreclient.CoreV1Interface, originalPodUID string, interval time.Duration, observe func(MigrationSourceClosureState, error)) (bool, error) {
	if interval <= 0 || interval > time.Minute {
		return false, fmt.Errorf("bounded migration source recovery interval required")
	}
	state, handled, err := session.AdvanceMigrationSourceClosure(ctx, core, originalPodUID)
	if !handled {
		return false, err
	}
	original := state.Migration
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return true, ctx.Err()
		}
		if session.Context().Err() != nil {
			return true, ErrLeadershipLost
		}
		if state.Migration != original || !handled {
			err = ErrMigrationSourcePending
		}
		if observe != nil {
			observe(state, err)
		}
		select {
		case <-ctx.Done():
			return true, ctx.Err()
		case <-session.Context().Done():
			return true, ErrLeadershipLost
		case <-ticker.C:
		}
		state, handled, err = session.AdvanceMigrationSourceClosure(ctx, core, originalPodUID)
	}
}
