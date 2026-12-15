// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/omec-project/openapi/v2/models"
	udmContext "github.com/omec-project/udm/context"
	"github.com/omec-project/util/httpwrapper"
)

func TestOldAmfDeregCallbackUri(t *testing.T) {
	const (
		oldCallback = "http://amf-old:29518/namf-callback/v1/imsi-001010000000001/deregistration-notify"
		amf1        = "amf-1"
	)

	tests := []struct {
		name   string
		oldAmf string
		newAmf string
		want   string
	}{
		{name: "same AMF registers again", oldAmf: amf1, newAmf: amf1, want: ""},
		{name: "new AMF notifies the old one", oldAmf: amf1, newAmf: "amf-2", want: oldCallback},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := oldAmfDeregCallbackUri(tc.oldAmf, oldCallback, tc.newAmf); got != tc.want {
				t.Fatalf("oldAmfDeregCallbackUri() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAmf3gppDeregReason(t *testing.T) {
	tests := []struct {
		name    string
		initial *bool
		want    models.DeregistrationReason
	}{
		{name: "initial registration", initial: new(true), want: models.DEREGISTRATIONREASON_UE_INITIAL_REGISTRATION},
		{name: "mobility registration", initial: new(false), want: models.DEREGISTRATIONREASON_UE_REGISTRATION_AREA_CHANGE},
		{name: "indication absent", initial: nil, want: models.DEREGISTRATIONREASON_UE_REGISTRATION_AREA_CHANGE},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			registration := models.Amf3GppAccessRegistration{InitialRegistrationInd: tc.initial}
			if got := amf3gppDeregReason(registration); got != tc.want {
				t.Fatalf("amf3gppDeregReason() = %s, want %s", got, tc.want)
			}
		})
	}
}

// deregNotifyRecorder is a fake AMF that records the Deregistration Notifications it receives.
type deregNotifyRecorder struct {
	mu      sync.Mutex
	reasons []models.DeregistrationReason
}

func (r *deregNotifyRecorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	var data models.DeregistrationData
	if err := json.NewDecoder(req.Body).Decode(&data); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	r.mu.Lock()
	r.reasons = append(r.reasons, data.GetDeregReason())
	r.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (r *deregNotifyRecorder) received() []models.DeregistrationReason {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reasons
}

// startAmfRegistrationFakes starts a fake UDR that accepts every PUT of an AMF registration, makes
// NRF discovery return it, and starts a fake AMF that records Deregistration Notifications.
func startAmfRegistrationFakes(t *testing.T) (amf *httptest.Server, notifications *deregNotifyRecorder) {
	t.Helper()
	udr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(udr.Close)
	t.Cleanup(stubNRFSearch(udr.URL))

	notifications = &deregNotifyRecorder{}
	amf = httptest.NewServer(notifications)
	t.Cleanup(amf.Close)
	return amf, notifications
}

func testGuami() models.Guami {
	return *models.NewGuami(*models.NewPlmnIdNid("001", "01"), "cafe00")
}

// TestHandleRegistrationAmf3gppAccessRequest checks the response code (TS 29.503 clause 5.3.2.2.2
// steps 2a and 2b) and the Deregistration Notification to the old AMF (step 2a) for the first
// registration, a re-registration by the same AMF, and a registration by a new AMF.
func TestHandleRegistrationAmf3gppAccessRequest(t *testing.T) {
	const supi = "imsi-001010000000101"
	amf, notifications := startAmfRegistrationFakes(t)
	t.Cleanup(func() {
		if ue, ok := udmContext.UDM_Self().UdmUeFindBySupi(supi); ok {
			ue.Amf3GppAccessRegistration = nil
			ue.ClearUdrUri()
		}
	})

	register := func(amfInstanceId string, initial bool) *httpwrapper.Response {
		registration := models.NewAmf3GppAccessRegistration(amfInstanceId, amf.URL+"/"+amfInstanceId, testGuami(),
			models.RATTYPE_NR)
		registration.SetInitialRegistrationInd(initial)
		request := httpwrapper.NewRequest(httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/", nil), *registration)
		request.Params["ueId"] = supi
		return HandleRegistrationAmf3gppAccessRequest(request)
	}

	if got := register("amf-1", true).Status; got != http.StatusCreated {
		t.Fatalf("first registration: status = %d, want %d", got, http.StatusCreated)
	}
	if got := register("amf-1", false).Status; got != http.StatusNoContent {
		t.Fatalf("same-AMF re-registration: status = %d, want %d", got, http.StatusNoContent)
	}
	if got := notifications.received(); len(got) != 0 {
		t.Fatalf("same-AMF re-registration notified the AMF: %v", got)
	}
	if got := register("amf-2", true).Status; got != http.StatusNoContent {
		t.Fatalf("new-AMF registration: status = %d, want %d", got, http.StatusNoContent)
	}
	want := []models.DeregistrationReason{models.DEREGISTRATIONREASON_UE_INITIAL_REGISTRATION}
	if got := notifications.received(); len(got) != 1 || got[0] != want[0] {
		t.Fatalf("new-AMF registration: notifications = %v, want %v", got, want)
	}
}

// TestHandleRegisterAmfNon3gppAccessRequest is the non-3GPP counterpart of
// TestHandleRegistrationAmf3gppAccessRequest (TS 29.503 clause 5.3.2.2.3 steps 2a and 2b).
func TestHandleRegisterAmfNon3gppAccessRequest(t *testing.T) {
	const supi = "imsi-001010000000102"
	amf, notifications := startAmfRegistrationFakes(t)
	t.Cleanup(func() {
		if ue, ok := udmContext.UDM_Self().UdmUeFindBySupi(supi); ok {
			ue.AmfNon3GppAccessRegistration = nil
			ue.ClearUdrUri()
		}
	})

	register := func(amfInstanceId string) *httpwrapper.Response {
		registration := models.NewAmfNon3GppAccessRegistration(amfInstanceId, models.IMSVOPS_HOMOGENEOUS_NON_SUPPORT,
			amf.URL+"/"+amfInstanceId, testGuami(), models.RATTYPE_WLAN)
		request := httpwrapper.NewRequest(httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/", nil), *registration)
		request.Params["ueId"] = supi
		return HandleRegisterAmfNon3gppAccessRequest(request)
	}

	if got := register("amf-1").Status; got != http.StatusCreated {
		t.Fatalf("first registration: status = %d, want %d", got, http.StatusCreated)
	}
	if got := register("amf-1").Status; got != http.StatusNoContent {
		t.Fatalf("same-AMF re-registration: status = %d, want %d", got, http.StatusNoContent)
	}
	if got := notifications.received(); len(got) != 0 {
		t.Fatalf("same-AMF re-registration notified the AMF: %v", got)
	}
	if got := register("amf-2").Status; got != http.StatusNoContent {
		t.Fatalf("new-AMF registration: status = %d, want %d", got, http.StatusNoContent)
	}
	want := []models.DeregistrationReason{models.DEREGISTRATIONREASON_UE_INITIAL_REGISTRATION}
	if got := notifications.received(); len(got) != 1 || got[0] != want[0] {
		t.Fatalf("new-AMF registration: notifications = %v, want %v", got, want)
	}
}
