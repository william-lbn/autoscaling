package hostexec

import (
	"context"
	"fmt"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
)

// ConfirmPrewarmBacking 验证同端预热所依附的原 Guest/Runner 和 Node 记账。
// PG 私有域及 Compute 域的固定额度已计入父预算，这里只读原持有，不另计或归还字节。
// 需要额外容量的预热必须走独立 Host 准入，不能使用此读回取得临时额度。
func (c *Consumer) ConfirmPrewarmBacking(ctx context.Context, snapshot *journal.Snapshot, key control.Key) error {
	if snapshot == nil || !snapshot.Dispatchable() || key.Validate() != nil {
		return fmt.Errorf("prewarm requires the dispatchable original VM and key")
	}
	model := snapshot.State()
	if model.Owner != c.actor || key.IssuerEpoch != c.actor.Epoch || model.PGInstance == nil ||
		*model.PGInstance != key.Instance || model.Active != nil || model.ServiceClosure != nil ||
		model.MigrationBlocksResources() {
		return fmt.Errorf("prewarm requires the original idle and retained VM budget")
	}
	if model.InitialHeld != nil {
		initial, err := model.InitialBudgetFor()
		if err != nil {
			return err
		}
		_, err = c.claims.ReadInitialBudget(ctx, snapshot, initial)
		return err
	}
	_, err := c.claims.ReadCurrent(ctx, snapshot)
	return err
}
