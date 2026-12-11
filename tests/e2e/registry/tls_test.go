package registry

import (
	"crypto/tls"
	"net/http/httptest"
	"testing"

	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
	"github.com/dragonflyoss/nydus/tests/e2e/util/registry"
	"github.com/stretchr/testify/assert"
)

func TestTLS(t *testing.T) {
	t.Parallel()
	image, proxy, _ := newRegistrySuite(t)

	caCert, serverCert := registry.NewTestCA(t)
	server := httptest.NewUnstartedServer(proxy)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	t.Cleanup(server.Close)

	tests := []struct {
		name   string
		tls    *mount.TLSConfig
		expect func(t *testing.T, err error)
	}{
		{
			name: "UntrustedCertificateFails",
			expect: func(t *testing.T, err error) {
				assert.Error(t, err)
			},
		},
		{
			name: "SkipVerifyAccepts",
			tls:  &mount.TLSConfig{SkipVerify: true},
			expect: func(t *testing.T, err error) {
				assert.NoError(t, err)
			},
		},
		{
			name: "CACertTrusts",
			tls:  &mount.TLSConfig{CACerts: []string{caCert}},
			expect: func(t *testing.T, err error) {
				assert.NoError(t, err)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			config := image.config(server.URL)
			config.HTTP.TLS = tc.tls
			m := image.mount(t, config)
			tc.expect(t, m.read(t, image, "data/size/02097153"))
		})
	}
}
