package collector

import (
	"errors"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/diskspool"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/machinecred"
)

// ErrCertificateValid — перевыпуск не нужен: сертификат действует дольше часа (продление идёт само по сети).
var ErrCertificateValid = errors.New("collector certificate still valid; renewal runs online")

// Expires — срок действующего сертификата коллектора.
func (c *Collector) Expires() time.Time { return c.certificate.Load().Leaf.NotAfter }

func (c *Collector) reissueEngine() (machinecred.Engine, error) {
	if c.Config.CredentialState == "" || len(c.signing) == 0 {
		return machinecred.Engine{}, errors.New("collector reissue requires managed credential directory and signing key")
	}
	return machinecred.Engine{Directory: c.Config.CredentialState, Claims: c.Claims, Signing: c.signing, Roots: c.roots, Wire: c.wire}, nil
}

// ReissueRequest — запрос перевыпуска для консоли центра (force — даже при действующем сертификате).
func (c *Collector) ReissueRequest(force bool) ([]byte, error) {
	if !force && time.Until(c.Expires()) > time.Hour {
		return nil, ErrCertificateValid
	}
	engine, e := c.reissueEngine()
	if e != nil {
		return nil, e
	}
	unlock, e := diskspool.Lock(c.Config.CredentialState)
	if e != nil {
		return nil, e
	}
	defer unlock()
	return engine.ReissueRequest(c.Expires())
}

// ReissueApply — установка результата консоли центра; следующий запуск коллектора берёт новый сертификат.
func (c *Collector) ReissueApply(raw []byte) (time.Time, error) {
	engine, e := c.reissueEngine()
	if e != nil {
		return time.Time{}, e
	}
	unlock, e := diskspool.Lock(c.Config.CredentialState)
	if e != nil {
		return time.Time{}, e
	}
	defer unlock()
	r, e := engine.ReissueApply(raw)
	return r.Expires, e
}
