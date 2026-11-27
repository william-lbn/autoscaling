package resourceguard

import "context"

type normalCacheQuotaCapability interface{ normalCacheQuotaProtocol(context.Context) uint32 }
