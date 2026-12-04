package passwordsafe

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
)

// Password Safe's own access policy can hold a release until an approver acts. The gateway must say so,
// and must not check the request in, which would withdraw it from the approvers.
func approvalSafe(t *testing.T, credStatus int, credBody string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var checkins atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case strings.HasSuffix(p, "/Auth/SignAppin"):
			w.WriteHeader(200)
		case strings.HasSuffix(p, "/ManagedAccounts"):
			_, _ = w.Write([]byte(`{"SystemId":1,"AccountId":2,"AccountName":"svc","SystemName":"db01"}`))
		case strings.HasSuffix(p, "/Requests") && r.Method == "POST":
			_, _ = w.Write([]byte(`"77"`))
		case strings.Contains(p, "/Credentials/"):
			w.WriteHeader(credStatus)
			_, _ = w.Write([]byte(credBody))
		case strings.HasSuffix(p, "/Checkin"):
			checkins.Add(1)
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &checkins
}

func TestAPendingApprovalIsReportedAndLeftWithTheApprovers(t *testing.T) {
	srv, checkins := approvalSafe(t, 409, `{"Message":"Request 77 has not been approved yet"}`)
	_, err := newProvider(t, srv).Get(context.Background(), provider.Ref{"system": "db01", "account": "svc"})
	if !errors.Is(err, provider.ErrApprovalPending) {
		t.Fatalf("want ErrApprovalPending, got %v", err)
	}
	if !strings.Contains(err.Error(), "not been approved") {
		t.Errorf("the Safe's own explanation should be kept for the investigator: %v", err)
	}
	if checkins.Load() != 0 {
		t.Fatal("checking in a pending request would withdraw it from the approvers")
	}
}

func TestOtherRefusalsAreStillCheckedIn(t *testing.T) {
	srv, checkins := approvalSafe(t, 500, `{"Message":"boom"}`)
	_, err := newProvider(t, srv).Get(context.Background(), provider.Ref{"system": "db01", "account": "svc"})
	if err == nil || errors.Is(err, provider.ErrApprovalPending) {
		t.Fatalf("a plain failure is not an approval wait: %v", err)
	}
	if checkins.Load() == 0 {
		t.Fatal("a failed checkout must not leave the request open")
	}
}
