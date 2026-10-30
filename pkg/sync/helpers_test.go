package sync

import (
	"gitlab.com/emperormk01/p2psync/pkg/fsindex"
)

func loadOrCreateSnapshot(p *peer) (*fsindex.Index, *fsindex.Ledger, error) {
	return fsindex.Load(p.meta)
}

func newScannerFor(p *peer) *fsindex.Scanner {
	return fsindex.NewScanner(p.root, p.eng.Cfg.ChunkSize)
}

func persistSnapshot(p *peer, ix *fsindex.Index, ledger *fsindex.Ledger) error {
	return fsindex.Persist(p.meta, ix, ledger)
}
