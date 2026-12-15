// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"testing"

	"github.com/omec-project/openapi/v2/models"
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
