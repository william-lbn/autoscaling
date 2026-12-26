package compute

import (
	"context"
	"encoding/json"
	"net/http"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

const prewarmPath = "/dsg/v1/cache/prewarm"

func (client *Client) PrewarmOrigin(ctx context.Context) (control.PrewarmOrigin, error) {
	var origin control.PrewarmOrigin
	if err := client.read(ctx, prewarmPath, &origin); err != nil {
		return origin, err
	}
	if origin.Validate() != nil || origin.Instance != client.instance {
		return control.PrewarmOrigin{}, &CallError{Code: "invalid_prewarm_origin", MayHaveExecuted: false}
	}
	return origin, nil
}

func (client *Client) StartPrewarm(ctx context.Context, intent control.PrewarmIntent) (control.PrewarmReceipt, error) {
	return client.prewarmCall(ctx, intent, prewarmPath, true, http.StatusAccepted)
}

func (client *Client) PrewarmStatus(ctx context.Context, intent control.PrewarmIntent) (control.PrewarmReceipt, error) {
	return client.prewarmCall(ctx, intent, prewarmPath+"/status", false, http.StatusOK)
}

func (client *Client) PrewarmProviderPlan(ctx context.Context, intent control.PrewarmIntent) (control.PrewarmProviderPlan, error) {
	var plan control.PrewarmProviderPlan
	if intent.Validate() != nil || intent.Key.Instance != client.instance || intent.Key.IssuerEpoch != client.epoch {
		return plan, &CallError{Code: "invalid_prewarm_binding", MayHaveExecuted: false}
	}
	payload, _ := json.Marshal(intent)
	request, err := client.prepare(ctx, prewarmPath+"/provider-plan", http.MethodPost, payload)
	if err != nil {
		return plan, err
	}
	if err = exchange(client.observer, request, &plan); err != nil {
		return control.PrewarmProviderPlan{}, err
	}
	if plan.Validate(intent) != nil {
		return control.PrewarmProviderPlan{}, &CallError{Code: "prewarm_provider_plan_unconfirmed", MayHaveExecuted: false}
	}
	return plan, nil
}

func (client *Client) CancelPrewarm(ctx context.Context, intent control.PrewarmIntent) (control.PrewarmReceipt, error) {
	return client.prewarmCall(ctx, intent, prewarmPath+"/cancel", false, http.StatusOK)
}

func (client *Client) prewarmCall(ctx context.Context, intent control.PrewarmIntent, path string, start bool, expected int) (control.PrewarmReceipt, error) {
	var fact control.PrewarmReceipt
	if intent.Validate() != nil || intent.Key.Instance != client.instance || intent.Key.IssuerEpoch > client.epoch ||
		start && intent.Key.IssuerEpoch != client.epoch {
		return fact, &CallError{Code: "invalid_prewarm_binding", MayHaveExecuted: false}
	}
	payload, _ := json.Marshal(intent)
	request, err := client.prepare(ctx, path, http.MethodPost, payload)
	if err != nil {
		return fact, err
	}
	// 仅查询和取消原任务时协商结果。启动与 Provider 授权仍使用原协议。
	if path == prewarmPath+"/status" || path == prewarmPath+"/cancel" {
		request.Header.Set("X-Neon-Prewarm-Result", "1")
	}
	pool := client.observer
	if start {
		pool = client.execution
	}
	if err := exchangeExpected(pool, request, expected, &fact); err != nil {
		return control.PrewarmReceipt{}, err
	}
	if fact.Validate(intent) != nil || fact.State == "unknown" {
		return control.PrewarmReceipt{}, &CallError{Code: "prewarm_unconfirmed", MayHaveExecuted: true}
	}
	return fact, nil
}
