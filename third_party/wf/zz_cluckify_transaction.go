// Copyright (c) 2021 The Inet.Af AUTHORS. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// CLUCKIFY local addition: the transaction API below is copied unchanged
// from upstream github.com/tailscale/wf at commit
// a7e78b7e39687777e93de0121f66bf43179e5ac6 (firewall.go). The pinned commit
// 6fbb0a6 already contains the underlying syscalls but not this wrapper.

package wf

import "errors"

// Transaction is a transaction in progress in a [Session].
type Transaction struct {
	s    *Session
	done bool // whether it was committed or aborted
}

// BeginTransaction begins a read/write transaction in the session.
// The changes made through the session from then on take effect together
// when the transaction is committed, and are discarded when it is aborted
// or the session is closed.
func (s *Session) BeginTransaction() (*Transaction, error) {
	if err := fwpmTransactionBegin0(s.handle, 0); err != nil {
		return nil, err
	}
	return &Transaction{s: s}, nil
}

// Commit commits the transaction.
func (tx *Transaction) Commit() error {
	if tx.done {
		return errors.New("transaction is already committed or aborted")
	}
	if err := fwpmTransactionCommit0(tx.s.handle); err != nil {
		return err
	}
	tx.done = true
	return nil
}

// Abort discards the changes made in the transaction.
// It does nothing if the transaction is already committed or aborted.
func (tx *Transaction) Abort() error {
	if tx.done {
		return nil
	}
	tx.done = true
	return fwpmTransactionAbort0(tx.s.handle)
}
