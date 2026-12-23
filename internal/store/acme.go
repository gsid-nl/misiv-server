// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package store

import "context"

// ACMEFile gives what was kept under a name, or ErrNotFound.
func (s *Store) ACMEFile(ctx context.Context, name string) ([]byte, error) {
	var content []byte
	err := s.db.QueryRowContext(ctx, "SELECT content FROM acme_files WHERE name = ?", name).Scan(&content)
	return content, notFound(err)
}

// PutACMEFile keeps something for ACMEFile, in the place of what had that name.
func (s *Store) PutACMEFile(ctx context.Context, name string, content []byte) error {
	_, err := s.exec(ctx, "INSERT INTO acme_files (name, content, changed_at) VALUES (?, ?, ?)"+s.dialect.OnDuplicate("name", "content = VALUES(content), changed_at = VALUES(changed_at)"), name, content, s.now())
	return err
}

// RemoveACMEFile forgets it. It can be gone already.
func (s *Store) RemoveACMEFile(ctx context.Context, name string) error {
	_, err := s.exec(ctx, "DELETE FROM acme_files WHERE name = ?", name)
	return err
}
