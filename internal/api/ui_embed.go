package api

import (
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"

	"github.com/phr3nzy/siembox/internal/api/ui"
)

type spaHandler struct {
	fsys fs.FS
}

func newSPAHandler() http.Handler {
	return &spaHandler{fsys: ui.SubFS()}
}

func (h *spaHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	applySecurityHeaders(w)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	cleaned := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if cleaned == "" || cleaned == "." {
		cleaned = "index.html"
	}

	if f, err := h.fsys.Open(cleaned); err == nil {
		stat, stErr := f.Stat()
		if stErr == nil && !stat.IsDir() {
			defer f.Close()
			if strings.HasPrefix(cleaned, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			if ct := mime.TypeByExtension(path.Ext(cleaned)); ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = io.Copy(w, f)
			}
			return
		}
		_ = f.Close()
	}

	// Fallback to SPA entrypoint index.html
	idx, err := h.fsys.Open("index.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer idx.Close()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, idx)
	}
}
