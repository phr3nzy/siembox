package engine

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/phr3nzy/siembox/internal/ingest"
)

type k2ConsumerHandle struct {
	cancel   context.CancelFunc
	done     chan struct{}
	consumer *ingest.K2Consumer
}

// StartK2Consumer starts or hot-reloads a per-tenant Cloudflare K2 Streams consumer under key.
// Consumers are tracked by Coordinator.bgWG and shut down cleanly on Coordinator.Close().
func (c *Coordinator) StartK2Consumer(key string, cfg ingest.K2Config) error {
	if c == nil {
		return errors.New("engine: coordinator is nil")
	}
	key = strings.TrimSpace(key)
	if key == "" {
		key = strings.TrimSpace(cfg.TenantID) + ":" + strings.TrimSpace(cfg.StreamID)
	}
	consumer, err := ingest.NewK2Consumer(cfg, c, c.tenants, c.meta)
	if err != nil {
		return err
	}

	// Cancel any prior consumer for this key and wait briefly for it to exit before starting
	// the replacement so two workers do not contend on the same subscription during hot-reload.
	c.k2Mu.Lock()
	prev := c.k2Consumers[key]
	if prev != nil {
		prev.cancel()
	}
	c.k2Mu.Unlock()
	if prev != nil && prev.done != nil {
		select {
		case <-prev.done:
		case <-time.After(2 * time.Second):
		}
	}

	c.mu.Lock()
	if c.closed || c.bgCtx == nil {
		c.mu.Unlock()
		return errors.New("engine: coordinator is not running")
	}
	parentCtx := c.bgCtx

	c.k2Mu.Lock()
	if cur, ok := c.k2Consumers[key]; ok && cur != nil && cur != prev {
		cur.cancel()
	}
	subCtx, cancel := context.WithCancel(parentCtx)
	done := make(chan struct{})
	c.k2Consumers[key] = &k2ConsumerHandle{
		cancel:   cancel,
		done:     done,
		consumer: consumer,
	}
	c.k2Mu.Unlock()

	c.bgWG.Add(1)
	c.mu.Unlock()

	go func() {
		defer close(done)
		defer c.bgWG.Done()
		_ = consumer.Run(subCtx)
	}()
	return nil
}

// StopK2Consumer cancels a running K2 consumer identified by key.
func (c *Coordinator) StopK2Consumer(key string) {
	if c == nil || key == "" {
		return
	}
	c.k2Mu.Lock()
	if h, ok := c.k2Consumers[key]; ok && h != nil {
		h.cancel()
		delete(c.k2Consumers, key)
	}
	c.k2Mu.Unlock()
}

// K2ConsumerStats returns operational stats for a supervised K2 consumer key if active.
func (c *Coordinator) K2ConsumerStats(key string) (ingest.K2ConsumerStats, bool) {
	if c == nil {
		return ingest.K2ConsumerStats{}, false
	}
	c.k2Mu.Lock()
	h := c.k2Consumers[key]
	c.k2Mu.Unlock()
	if h == nil || h.consumer == nil {
		return ingest.K2ConsumerStats{}, false
	}
	return h.consumer.Stats(), true
}

// ConfigureK2Producer starts, hot-reloads, or stops (when StreamID and Endpoint are empty)
// the asynchronous bounded Cloudflare K2 mirror producer.
func (c *Coordinator) ConfigureK2Producer(cfg ingest.K2Config) error {
	if c == nil {
		return errors.New("engine: coordinator is nil")
	}
	if strings.TrimSpace(cfg.StreamID) == "" && strings.TrimSpace(cfg.Endpoint) == "" {
		c.k2Mu.Lock()
		if c.k2ProdCancel != nil {
			c.k2ProdCancel()
			c.k2ProdCancel = nil
		}
		c.k2Producer.Store(nil)
		c.k2Mu.Unlock()
		return nil
	}

	prod, err := ingest.NewK2Producer(cfg)
	if err != nil {
		return err
	}

	c.mu.Lock()
	if c.closed || c.bgCtx == nil {
		c.mu.Unlock()
		return errors.New("engine: coordinator is not running")
	}
	parentCtx := c.bgCtx

	c.k2Mu.Lock()
	if c.k2ProdCancel != nil {
		c.k2ProdCancel()
	}
	prodCtx, cancel := context.WithCancel(parentCtx)
	c.k2Producer.Store(prod)
	c.k2ProdCancel = cancel
	c.k2Mu.Unlock()

	c.bgWG.Add(1)
	c.mu.Unlock()

	go func() {
		defer c.bgWG.Done()
		prod.Run(prodCtx)
	}()
	return nil
}

// K2ProducerDropped returns the total number of mirror events dropped due to a full K2 queue.
func (c *Coordinator) K2ProducerDropped() uint64 {
	if c == nil {
		return 0
	}
	if p := c.k2Producer.Load(); p != nil {
		return p.Dropped()
	}
	return 0
}

func (c *Coordinator) enqueueK2Mirror(tenantID, kind string, payload any) {
	if c == nil {
		return
	}
	if p := c.k2Producer.Load(); p != nil {
		p.Enqueue(tenantID, kind, payload)
	}
}

func (c *Coordinator) startConfiguredK2(ctx context.Context) error {
	if c == nil || c.cfg == nil {
		return nil
	}

	envProducerStarted := false
	if strings.TrimSpace(c.cfg.K2StreamID) != "" || strings.TrimSpace(c.cfg.K2Endpoint) != "" {
		if c.cfg.K2ProduceEnabled {
			if err := c.ConfigureK2Producer(ingest.K2Config{
				StreamID:      c.cfg.K2StreamID,
				Endpoint:      c.cfg.K2Endpoint,
				AllowPrivate:  c.cfg.AllowPrivateWebhooks,
				Token:         c.cfg.K2Token,
				MirrorSignals: c.cfg.K2MirrorSignals,
			}); err != nil {
				return err
			}
			envProducerStarted = true
		}

		if c.cfg.K2ConsumeEnabled {
			slug := strings.TrimSpace(c.cfg.K2TenantSlug)
			if slug == "" && c.cfg.SingleOrg {
				slug = "default"
			}
			if slug != "" {
				ten, err := c.meta.GetTenantBySlug(ctx, slug)
				if err == nil && ten != nil {
					if err := c.StartK2Consumer("env:"+ten.ID+":"+c.cfg.K2StreamID, ingest.K2Config{
						StreamID:         c.cfg.K2StreamID,
						Endpoint:         c.cfg.K2Endpoint,
						AllowPrivate:     c.cfg.AllowPrivateWebhooks,
						Token:            c.cfg.K2Token,
						TenantID:         ten.ID,
						SubscriptionName: c.cfg.K2Subscription,
						StartAt:          c.cfg.K2StartAt,
					}); err != nil {
						return err
					}
				}
			}
		}
	}

	// Restore persisted per-tenant K2 Streams consumers (and single-org mirror producer) across restarts.
	if c.meta != nil {
		if persisted, err := c.meta.ListEnabledK2TenantSettings(ctx); err == nil {
			for _, ts := range persisted {
				if ts.TenantID == "" || ts.TenantID == "demo" {
					continue
				}
				if strings.TrimSpace(ts.K2StreamID) == "" && strings.TrimSpace(ts.K2Endpoint) == "" {
					continue
				}
				if ts.K2ConsumeEnabled && strings.TrimSpace(ts.K2Token) != "" {
					_ = c.StartK2Consumer("tenant:"+ts.TenantID+":"+ts.K2StreamID, ingest.K2Config{
						StreamID:         ts.K2StreamID,
						Endpoint:         ts.K2Endpoint,
						AllowPrivate:     c.cfg.AllowPrivateWebhooks,
						Token:            ts.K2Token,
						TenantID:         ts.TenantID,
						SubscriptionName: ts.K2Subscription,
						StartAt:          ts.K2StartAt,
					})
				}
				if c.cfg.SingleOrg && !envProducerStarted && ts.K2ProduceEnabled && strings.TrimSpace(ts.K2Token) != "" {
					if err := c.ConfigureK2Producer(ingest.K2Config{
						StreamID:      ts.K2StreamID,
						Endpoint:      ts.K2Endpoint,
						AllowPrivate:  c.cfg.AllowPrivateWebhooks,
						Token:         ts.K2Token,
						MirrorSignals: ts.K2MirrorSignals,
					}); err == nil {
						envProducerStarted = true
					}
				}
			}
		}
	}
	return nil
}
