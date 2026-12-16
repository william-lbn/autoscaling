package owner

import (
	"context"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

func TestIdleRootFirstWindowCancelDuringRead(t *testing.T) {
	parent, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	cause := errors.New("上级会话已取消")
	failure := &resourceguard.ClientError{Code: "response_unconfirmed", HTTPStatus: http.StatusBadGateway}
	reads := 0
	facts, err := reobserveIdleRoot(parent, func(ctx context.Context) (idleRootFacts, error) {
		reads++
		if reads != 1 || ctx.Err() != nil {
			t.Fatal("首读前上下文失效或取消后发生复读")
		}
		cancel(cause)
		if ctx.Err() != context.Canceled || context.Cause(ctx) != cause {
			t.Fatal("首读没有收到上级取消及原原因")
		}
		return idleRootFacts{stage: "root_state_read"}, failure
	}, func(context.Context) error {
		t.Fatal("首读期间上级已取消，禁止再核验复读资格")
		return nil
	})
	if reads != 1 || facts.stage != "root_state_read" || err != failure {
		t.Fatal("未保留首读的原始阶段和错误")
	}
}

func TestIdleRootFirstWindowCancelDuringCheck(t *testing.T) {
	for _, earlier := range []bool{false, true} {
		name := "local_window"
		if earlier {
			name = "earlier_parent"
		}
		t.Run(name, func(t *testing.T) {
			limit := time.Minute
			if earlier {
				limit = 8 * time.Second
			}
			parent, cancel := context.WithTimeout(t.Context(), limit)
			defer cancel()
			parentEnd, _ := parent.Deadline()
			failure := &resourceguard.ClientError{Code: "response_unconfirmed", HTTPStatus: http.StatusServiceUnavailable}
			var readStarted time.Time
			reads, checks := 0, 0
			before := time.Now()
			facts, err := reobserveIdleRoot(parent, func(ctx context.Context) (idleRootFacts, error) {
				readStarted = time.Now()
				reads++
				if reads != 1 || ctx.Err() != nil {
					t.Fatal("首读开始时已失效或上级取消后发生复读")
				}
				if deadline, ok := ctx.Deadline(); !ok || deadline.After(parentEnd) || (earlier && !deadline.Equal(parentEnd)) {
					t.Fatal("首读未遵守上级期限")
				}
				return idleRootFacts{stage: "root_process_read"}, failure
			}, func(ctx context.Context) error {
				checks++
				deadline, ok := ctx.Deadline()
				if reads != 1 || checks != 1 || !ok || ctx.Err() != nil {
					t.Fatal("复读前只允许一次有效核验")
				}
				if earlier {
					if !deadline.Equal(parentEnd) {
						t.Fatal("更早的上级期限未生效")
					}
				} else if deadline.Before(before.Add(14*time.Second)) || deadline.After(readStarted.Add(14*time.Second)) {
					t.Fatal("复读窗口未从首读前起算十四秒")
				}
				// 核验本身成功，但上级已取消。禁止继续下一次核验和复读。
				cancel()
				if ctx.Err() != context.Canceled {
					t.Fatal("核验上下文丢失上级取消")
				}
				return nil
			})
			if reads != 1 || checks != 1 || facts.stage != "root_process_read" || err != failure {
				t.Fatal("取消后未停止在原始进程读取失败")
			}
		})
	}
}

func TestIdleRootFirstWindowExhaustedByRead(t *testing.T) {
	if os.Getenv("NEON_DSGA_REAL_IDLE_WINDOW") != "1" {
		t.Skip("仅在显式启用真实十四秒窗口的验收中运行")
	}
	failure := &resourceguard.ClientError{Code: "response_unconfirmed", HTTPStatus: http.StatusGatewayTimeout}
	reads := 0
	parent := t.Context()
	facts, err := reobserveIdleRoot(parent, func(ctx context.Context) (idleRootFacts, error) {
		reads++
		if reads != 1 || ctx.Err() != nil {
			t.Fatal("首读开始时已失效或窗口耗尽后发生复读")
		}
		// 从进入回调后再等满窗口，模拟首读失败迟到。只让独立时钟到期，
		// 保持上级有效，避免误把父级取消当作本地窗口耗尽。
		end := time.Now().Add(14 * time.Second)
		clock, stop := context.WithDeadline(parent, end)
		defer stop()
		<-clock.Done()
		if clock.Err() != context.DeadlineExceeded || time.Now().Before(end) || parent.Err() != nil {
			t.Fatal("未能隔离十四秒本地窗口")
		}
		return idleRootFacts{stage: "root_state_read"}, failure
	}, func(context.Context) error {
		t.Fatal("首读耗尽全部时间后仍核验复读资格")
		return nil
	})
	if reads != 1 || facts.stage != "root_state_read" || err != failure || parent.Err() != nil {
		t.Fatal("窗口耗尽后未保留原始读取错误或错误取消了上级")
	}
}
