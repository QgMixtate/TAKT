//go:build !linux

package agent

// hostSampler — метрики Windows и прочих ОС — следующим шагом C55 (пока нет).
func hostSampler() sampler { return nil }
