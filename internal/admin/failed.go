// Copyright 2026 GSID
// SPDX-License-Identifier: AGPL-3.0-only

package admin

import (
	"errors"
	"net/http"
	"time"

	"github.com/gsid-nl/misiv-server/internal/queuedir"
)

// failed is a message that the server could not take in: it is in the folder failed of the
// queue folder.
type failed struct {
	Name string `json:"name"`
	// Kind is in for one that came in, out for one to send.
	Kind      string    `json:"kind"`
	SizeBytes int64     `json:"sizeBytes"`
	CreatedAt time.Time `json:"createdAt"`
	FailedAt  time.Time `json:"failedAt"`
	Reason    string    `json:"reason"`
	// Sender and Recipients are those of a message to send; null for one that came in.
	Sender     *string  `json:"sender"`
	Recipients []string `json:"recipients"`
}

func failedFrom(m queuedir.FailedMessage) failed {
	out := failed{Name: m.Name, Kind: m.Envelope.Kind, SizeBytes: m.Size, CreatedAt: m.Made.UTC(), FailedAt: m.At, Reason: m.Reason, Recipients: []string{}}
	if o := m.Envelope.Out; o != nil {
		out.Sender = new(o.Sender)
		for _, r := range o.Recipients {
			out.Recipients = append(out.Recipients, r.Address.String())
		}
	}
	return out
}

func (h *handler) folder() (*queuedir.Dir, error) {
	if h.Folder == nil {
		return nil, &problem{http.StatusNotFound, "not_found", "this server has no queue folder"}
	}
	return h.Folder, nil
}

func failedProblem(err error) error {
	if errors.Is(err, queuedir.ErrNoName) {
		return &problem{http.StatusNotFound, "not_found", "there is no such message in the folder failed"}
	}
	return err
}

func (h *handler) listFailed(*http.Request) (answer, error) {
	folder, err := h.folder()
	if err != nil {
		return answer{}, err
	}
	list, err := folder.Failed()
	if err != nil {
		return answer{}, err
	}
	out := struct {
		Messages []failed `json:"messages"`
	}{Messages: []failed{}}
	for _, m := range list {
		out.Messages = append(out.Messages, failedFrom(m))
	}
	return answer{http.StatusOK, out}, nil
}

func (h *handler) showFailed(r *http.Request) (answer, error) {
	folder, err := h.folder()
	if err != nil {
		return answer{}, err
	}
	m, err := folder.FailedOne(r.PathValue("name"))
	if err != nil {
		return answer{}, failedProblem(err)
	}
	return answer{http.StatusOK, failedFrom(m)}, nil
}

func (h *handler) retryFailed(r *http.Request) (answer, error) {
	folder, err := h.folder()
	if err != nil {
		return answer{}, err
	}
	if err := folder.Retry(r.PathValue("name")); err != nil {
		return answer{}, failedProblem(err)
	}
	h.Log.Info("a message in the folder failed is tried again", "name", r.PathValue("name"))
	return answer{status: http.StatusNoContent}, nil
}

func (h *handler) removeFailed(r *http.Request) (answer, error) {
	folder, err := h.folder()
	if err != nil {
		return answer{}, err
	}
	if err := folder.RemoveFailed(r.PathValue("name")); err != nil {
		return answer{}, failedProblem(err)
	}
	h.Log.Info("a message in the folder failed is removed", "name", r.PathValue("name"))
	return answer{status: http.StatusNoContent}, nil
}
