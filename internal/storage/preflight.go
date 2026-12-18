package storage

import (
	"context"
	"os"
	"time"

	"github.com/tangguard/tangguard/internal/worker"
)

// CheckWorker exercises the installed launcher before migration or admission.
// The private runtime directory is outside the installation and its backups.
func CheckWorker(ctx context.Context, runtimeDir string) (err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	dir, err := os.MkdirTemp(runtimeDir, "probe-")
	if err != nil {
		return ErrWrite
	}
	defer func() {
		if os.Chmod(dir, 0700) != nil || os.RemoveAll(dir) != nil {
			err = ErrWrite
		}
	}()
	signing, err := generate(ctx, dir, "ES512")
	if err != nil {
		return err
	}
	exchange, err := generate(ctx, dir, "ECMR")
	if err != nil {
		return err
	}
	if os.Chmod(dir, 0500) != nil || !verifyPair(dir, Device{Signing: signing, Exchange: exchange}) {
		return ErrKeys
	}
	body, err := runJOSE(ctx, dir, "jwk", "pub", "-i", "ECMR.jwk")
	if err != nil {
		return err
	}
	p, err := (worker.Request{Method: "POST", Path: "/rec/" + exchange, ContentType: worker.JWK, Body: body}).Prepare()
	if err != nil {
		return err
	}
	fd, err := os.Open(dir)
	if err != nil {
		return ErrKeys
	}
	defer fd.Close()
	resp, err := p.Run(ctx, fd)
	if err != nil {
		return err
	}
	if resp.Status != 200 {
		return worker.ErrWorker
	}
	return nil
}
