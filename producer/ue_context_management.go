// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0
//

package producer

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/omec-project/openapi/v2/Nudr_DR"
	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/openapi/v2/utils"
	"github.com/omec-project/udm/consumer"
	udmContext "github.com/omec-project/udm/context"
	"github.com/omec-project/udm/logger"
	stats "github.com/omec-project/udm/metrics"
	"github.com/omec-project/udm/producer/callback"
	"github.com/omec-project/util/httpwrapper"
)

const (
	uecmAmf3gppAccess    = "amf-3gpp-access"
	uecmAmfNon3gppAccess = "amf-non-3gpp-access"
	uecmSmfRegistrations = "smf-registrations"
)

func createUDMClientToUDR(id string) (*Nudr_DR.APIClient, error) {
	uri := getUdrURI(id)
	if uri == "" {
		logger.Handlelog.Errorf("ID[%s] does not match any UDR", id)
		return nil, fmt.Errorf("no UDR URI found")
	}
	configuration := Nudr_DR.NewConfiguration()
	serverConfig := &configuration.Servers[0]
	if apiRootVar, exists := serverConfig.Variables["apiRoot"]; exists {
		apiRootVar.DefaultValue = uri
		serverConfig.Variables["apiRoot"] = apiRootVar
	}
	return Nudr_DR.NewAPIClient(configuration), nil
}

func getUdrURI(id string) string {
	if strings.Contains(id, "imsi") || strings.Contains(id, "nai") { // supi
		ue, ok := udmContext.UDM_Self().UdmUeFindBySupi(id)
		if ok {
			return ue.GetOrSetUdrUri(func() string {
				return consumer.SendNFInstancesUDR(id, consumer.NFDiscoveryToUDRParamSupi)
			})
		}
		ue = udmContext.UDM_Self().NewUdmUe(id)
		return ue.GetOrSetUdrUri(func() string {
			return consumer.SendNFInstancesUDR(id, consumer.NFDiscoveryToUDRParamSupi)
		})
	} else if strings.Contains(id, "pei") {
		var udrURI string
		udmContext.UDM_Self().UdmUePool.Range(func(key, value any) bool {
			ue := value.(*udmContext.UdmUeContext)
			// Consolidation of PEI logic: Check both 3GPP and Non-3GPP registrations
			is3GppMatch := ue.Amf3GppAccessRegistration != nil && ue.Amf3GppAccessRegistration.GetPei() == id
			isNon3GppMatch := ue.AmfNon3GppAccessRegistration != nil && ue.AmfNon3GppAccessRegistration.GetPei() == id
			if is3GppMatch || isNon3GppMatch {
				udrURI = ue.GetOrSetUdrUri(func() string {
					return consumer.SendNFInstancesUDR(ue.Supi, consumer.NFDiscoveryToUDRParamSupi)
				})
				return false // Stop iteration
			}
			return true
		})
		return udrURI
	} else if strings.Contains(id, "extgroupid") {
		// extra group id
		return consumer.SendNFInstancesUDR(id, consumer.NFDiscoveryToUDRParamExtGroupId)
	} else if strings.Contains(id, "msisdn") || strings.Contains(id, "extid") {
		// gpsi
		return consumer.SendNFInstancesUDR(id, consumer.NFDiscoveryToUDRParamGpsi)
	}
	return consumer.SendNFInstancesUDR("", consumer.NFDiscoveryToUDRParamNone)
}

func HandleGetAmf3gppAccessRequest(request *httpwrapper.Request) *httpwrapper.Response {
	logger.UecmLog.Debugf("Handle HandleGetAmf3gppAccessRequest")
	ueID := request.Params["ueId"]
	supportedFeatures := request.Query.Get("supported-features")
	response, problemDetails := GetAmf3gppAccessProcedure(ueID, supportedFeatures)
	if response != nil {
		stats.IncrementUdmUeContextManagementStats("get", uecmAmf3gppAccess, "SUCCESS")
		// status code is based on SPEC, and option headers
		return httpwrapper.NewResponse(http.StatusOK, nil, response)
	}
	if problemDetails != nil {
		stats.IncrementUdmUeContextManagementStats("get", uecmAmf3gppAccess, "FAILURE")
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	problemDetails = utils.ProblemDetailsUnspecified()
	stats.IncrementUdmUeContextManagementStats("get", uecmAmf3gppAccess, "FAILURE")
	return httpwrapper.NewResponse(http.StatusForbidden, nil, problemDetails)
}

func GetAmf3gppAccessProcedure(ueID string, supportedFeatures string) (
	response *models.Amf3GppAccessRegistration, problemDetails *models.ProblemDetails,
) {
	clientAPI, err := createUDMClientToUDR(ueID)
	if err != nil {
		return nil, utils.ProblemDetailsSystemFailure(err.Error())
	}

	apiQueryAmfContext3gppRequest := clientAPI.AMF3GPPAccessRegistrationDocumentAPI.
		QueryAmfContext3gpp(context.Background(), ueID)
	apiQueryAmfContext3gppRequest = apiQueryAmfContext3gppRequest.SupportedFeatures(supportedFeatures)
	amf3GppAccessRegistration, resp, err := clientAPI.AMF3GPPAccessRegistrationDocumentAPI.
		QueryAmfContext3gppExecute(apiQueryAmfContext3gppRequest)
	if err != nil {
		return nil, problemDetailsFromClientError(logger.UecmLog, resp, err)
	}
	defer func() {
		if rspCloseErr := resp.Body.Close(); rspCloseErr != nil {
			logger.UecmLog.Errorf("QueryAmfContext3gpp response body cannot close: %+v", rspCloseErr)
		}
	}()

	return amf3GppAccessRegistration, nil
}

func HandleGetAmfNon3gppAccessRequest(request *httpwrapper.Request) *httpwrapper.Response {
	logger.UecmLog.Debugln("handle GetAmfNon3gppAccessRequest")
	ueId := request.Params["ueId"]
	supportedFeatures := request.Query.Get("supported-features")
	response, problemDetails := GetAmfNon3gppAccessProcedure(supportedFeatures, ueId)
	if response != nil {
		stats.IncrementUdmUeContextManagementStats("get", uecmAmfNon3gppAccess, "SUCCESS")
		// status code is based on SPEC, and option headers
		return httpwrapper.NewResponse(http.StatusOK, nil, response)
	}
	if problemDetails != nil {
		stats.IncrementUdmUeContextManagementStats("get", uecmAmfNon3gppAccess, "FAILURE")
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	problemDetails = utils.ProblemDetailsUnspecified()
	stats.IncrementUdmUeContextManagementStats("get", uecmAmfNon3gppAccess, "FAILURE")
	return httpwrapper.NewResponse(http.StatusForbidden, nil, problemDetails)
}

func GetAmfNon3gppAccessProcedure(supportedFeatures, ueID string) (response *models.AmfNon3GppAccessRegistration,
	problemDetails *models.ProblemDetails,
) {
	clientAPI, err := createUDMClientToUDR(ueID)
	if err != nil {
		return nil, utils.ProblemDetailsSystemFailure(err.Error())
	}

	apiQueryAmfContextNon3gppRequest := clientAPI.AMFNon3GPPAccessRegistrationDocumentAPI.
		QueryAmfContextNon3gpp(context.Background(), ueID)
	apiQueryAmfContextNon3gppRequest = apiQueryAmfContextNon3gppRequest.SupportedFeatures(supportedFeatures)
	amfNon3GppAccessRegistration, resp, err := clientAPI.AMFNon3GPPAccessRegistrationDocumentAPI.
		QueryAmfContextNon3gppExecute(apiQueryAmfContextNon3gppRequest)
	if err != nil {
		return nil, problemDetailsFromClientError(logger.UecmLog, resp, err)
	}
	defer func() {
		if rspCloseErr := resp.Body.Close(); rspCloseErr != nil {
			logger.UecmLog.Errorf("QueryAmfContextNon3gpp response body cannot close: %+v", rspCloseErr)
		}
	}()

	return amfNon3GppAccessRegistration, nil
}

func HandleRegistrationAmf3gppAccessRequest(request *httpwrapper.Request) *httpwrapper.Response {
	logger.UecmLog.Debugln("handle RegistrationAmf3gppAccess")
	registerRequest := request.Body.(models.Amf3GppAccessRegistration)
	ueID := request.Params["ueId"]
	logger.UecmLog.Debugf("UEID: %s", ueID)
	header, response, problemDetails := RegistrationAmf3gppAccessProcedure(registerRequest, ueID)
	if response != nil {
		stats.IncrementUdmUeContextManagementStats("create", uecmAmf3gppAccess, "SUCCESS")
		// status code is based on SPEC, and option headers
		return httpwrapper.NewResponse(http.StatusCreated, header, response)
	}
	if problemDetails != nil {
		stats.IncrementUdmUeContextManagementStats("create", uecmAmf3gppAccess, "FAILURE")
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	stats.IncrementUdmUeContextManagementStats("create", uecmAmf3gppAccess, "SUCCESS")
	return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
}

// oldAmfDeregCallbackUri returns the callback URI on which to notify the old AMF that it no longer
// serves the UE, or "" when there is no old AMF to notify. The UDM notifies only the old AMF
// (TS 29.503 clause 5.3.2.2.2, TS 23.502 clause 4.2.2.2.2 step 14d): when the same AMF registers
// again, for instance after a mobility or periodic registration update, there is no old AMF, and
// notifying it would make it deregister the UE it is serving.
func oldAmfDeregCallbackUri(oldAmfInstanceId, oldCallbackUri, newAmfInstanceId string) string {
	if oldAmfInstanceId == newAmfInstanceId {
		return ""
	}
	return oldCallbackUri
}

// amf3gppDeregReason returns why the old AMF is being deregistered for 3GPP access: a new AMF
// serving the UE after an initial registration, or after a registration area change otherwise
// (TS 29.503 clause 6.2.6.3.3, TS 23.502 clause 4.2.2.2.2 step 14d).
func amf3gppDeregReason(registerRequest models.Amf3GppAccessRegistration) models.DeregistrationReason {
	if registerRequest.GetInitialRegistrationInd() {
		return models.DEREGISTRATIONREASON_UE_INITIAL_REGISTRATION
	}
	return models.DEREGISTRATIONREASON_UE_REGISTRATION_AREA_CHANGE
}

// RegistrationAmf3gppAccessProcedure TS 29.503 5.3.2.2.2
func RegistrationAmf3gppAccessProcedure(registerRequest models.Amf3GppAccessRegistration, ueID string) (
	header http.Header, response *models.Amf3GppAccessRegistration, problemDetails *models.ProblemDetails,
) {
	// TODO: EPS interworking with N26 is not supported yet in this stage
	// Whether the registration exists decides the success response (TS 29.503 clause 5.3.2.2.2
	// steps 2a and 2b), independently of whether there is an old AMF to notify.
	registrationExists := udmContext.UDM_Self().UdmAmf3gppRegContextExists(ueID)
	callbackOldUri := ""
	if registrationExists {
		ue, _ := udmContext.UDM_Self().UdmUeFindBySupi(ueID)
		if old := ue.Amf3GppAccessRegistration; old != nil {
			callbackOldUri = oldAmfDeregCallbackUri(old.GetAmfInstanceId(), old.GetDeregCallbackUri(),
				registerRequest.GetAmfInstanceId())
		}
	}

	udmContext.UDM_Self().CreateAmf3gppRegContext(ueID, registerRequest)

	clientAPI, err := createUDMClientToUDR(ueID)
	if err != nil {
		return nil, nil, utils.ProblemDetailsSystemFailure(err.Error())
	}

	apiCreateAmfContext3gppRequest := clientAPI.AMF3GPPAccessRegistrationDocumentAPI.CreateAmfContext3gpp(context.Background(), ueID)
	apiCreateAmfContext3gppRequest = apiCreateAmfContext3gppRequest.Amf3GppAccessRegistration(registerRequest)
	_, resp, err := clientAPI.AMF3GPPAccessRegistrationDocumentAPI.CreateAmfContext3gppExecute(apiCreateAmfContext3gppRequest)
	if err != nil {
		logger.UecmLog.Errorln("CreateAmfContext3gpp error:", err)
		return nil, nil, problemDetailsFromClientError(logger.UecmLog, resp, err)
	}
	defer func() {
		if rspCloseErr := resp.Body.Close(); rspCloseErr != nil {
			logger.UecmLog.Errorf("CreateAmfContext3gpp response body cannot close: %+v", rspCloseErr)
		}
	}()

	// TS 23.502 4.2.2.2.2 14d: UDM initiate a Nudm_UECM_DeregistrationNotification to the old AMF
	// corresponding to the same (e.g. 3GPP) access, if one exists
	if callbackOldUri != "" {
		deregistData := models.NewDeregistrationData(amf3gppDeregReason(registerRequest))
		deregistData.SetAccessType(models.ACCESSTYPE__3_GPP_ACCESS)
		callback.SendOnDeregistrationNotification3gpp(callbackOldUri, *deregistData) // Deregistration Notify Triggered
	}
	if registrationExists {
		return nil, nil, nil
	}
	header = make(http.Header)
	udmUe, _ := udmContext.UDM_Self().UdmUeFindBySupi(ueID)
	header.Set("Location", udmUe.GetLocationURI(udmContext.LocationUriAmf3GppAccessRegistration))
	return header, &registerRequest, nil
}

// HandleRegisterAmfNon3gppAccessRequest TS 29.503 5.3.2.2.3
func HandleRegisterAmfNon3gppAccessRequest(request *httpwrapper.Request) *httpwrapper.Response {
	logger.UecmLog.Debugln("handle RegisterAmfNon3gppAccessRequest")
	registerRequest := request.Body.(models.AmfNon3GppAccessRegistration)
	ueID := request.Params["ueId"]
	header, response, problemDetails := RegisterAmfNon3gppAccessProcedure(registerRequest, ueID)
	if response != nil {
		stats.IncrementUdmUeContextManagementStats("create", uecmAmfNon3gppAccess, "SUCCESS")
		// status code is based on SPEC, and option headers
		return httpwrapper.NewResponse(http.StatusCreated, header, response)
	}
	if problemDetails != nil {
		stats.IncrementUdmUeContextManagementStats("create", uecmAmfNon3gppAccess, "FAILURE")
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	stats.IncrementUdmUeContextManagementStats("create", uecmAmfNon3gppAccess, "SUCCESS")
	return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
}

func RegisterAmfNon3gppAccessProcedure(registerRequest models.AmfNon3GppAccessRegistration, ueID string) (
	header http.Header, response *models.AmfNon3GppAccessRegistration, problemDetails *models.ProblemDetails,
) {
	// Whether the registration exists decides the success response (TS 29.503 clause 5.3.2.2.3
	// steps 2a and 2b), independently of whether there is an old AMF to notify.
	registrationExists := udmContext.UDM_Self().UdmAmfNon3gppRegContextExists(ueID)
	callbackOldUri := ""
	if registrationExists {
		ue, _ := udmContext.UDM_Self().UdmUeFindBySupi(ueID)
		if old := ue.AmfNon3GppAccessRegistration; old != nil {
			callbackOldUri = oldAmfDeregCallbackUri(old.GetAmfInstanceId(), old.GetDeregCallbackUri(),
				registerRequest.GetAmfInstanceId())
		}
	}

	udmContext.UDM_Self().CreateAmfNon3gppRegContext(ueID, registerRequest)

	clientAPI, err := createUDMClientToUDR(ueID)
	if err != nil {
		return nil, nil, utils.ProblemDetailsSystemFailure(err.Error())
	}

	apiCreateAmfContextNon3gppRequest := clientAPI.AMFNon3GPPAccessRegistrationDocumentAPI.CreateAmfContextNon3gpp(
		context.Background(), ueID)
	apiCreateAmfContextNon3gppRequest = apiCreateAmfContextNon3gppRequest.AmfNon3GppAccessRegistration(registerRequest)
	_, resp, err := clientAPI.AMFNon3GPPAccessRegistrationDocumentAPI.CreateAmfContextNon3gppExecute(apiCreateAmfContextNon3gppRequest)
	if err != nil {
		return nil, nil, problemDetailsFromClientError(logger.UecmLog, resp, err)
	}
	defer func() {
		if rspCloseErr := resp.Body.Close(); rspCloseErr != nil {
			logger.UecmLog.Errorf("CreateAmfContextNon3gpp response body cannot close: %+v", rspCloseErr)
		}
	}()

	// TS 23.502 4.2.2.2.2 14d: UDM initiate a Nudm_UECM_DeregistrationNotification to the old AMF
	// corresponding to the same (e.g. 3GPP) access, if one exists
	if callbackOldUri != "" {
		// A non-3GPP registration carries no initialRegistrationInd and has no registration area
		// to change, so a new AMF here always serves the UE after a registration over non-3GPP
		// access.
		deregistData := models.NewDeregistrationData(models.DEREGISTRATIONREASON_UE_INITIAL_REGISTRATION)
		deregistData.SetAccessType(models.ACCESSTYPE_NON_3_GPP_ACCESS)
		callback.SendOnDeregistrationNotificationNon3gpp(callbackOldUri, *deregistData) // Deregistration Notify Triggered
	}
	if registrationExists {
		return nil, nil, nil
	}
	header = make(http.Header)
	udmUe, _ := udmContext.UDM_Self().UdmUeFindBySupi(ueID)
	header.Set("Location", udmUe.GetLocationURI(udmContext.LocationUriAmfNon3GppAccessRegistration))
	return header, &registerRequest, nil
}

// HandleUpdateAmf3gppAccessRequest TODO: ueID may be SUPI or GPSI, but this function did not handle this condition
func HandleUpdateAmf3gppAccessRequest(request *httpwrapper.Request) *httpwrapper.Response {
	logger.UecmLog.Debugln("handle UpdateAmf3gppAccessRequest")
	amf3GppAccessRegistrationModification := request.Body.(models.Amf3GppAccessRegistrationModification)
	ueID := request.Params["ueId"]
	problemDetails := UpdateAmf3gppAccessProcedure(amf3GppAccessRegistrationModification, ueID)
	if problemDetails != nil {
		stats.IncrementUdmUeContextManagementStats("update", uecmAmf3gppAccess, "FAILURE")
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	stats.IncrementUdmUeContextManagementStats("update", uecmAmf3gppAccess, "SUCCESS")
	return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
}

func UpdateAmf3gppAccessProcedure(request models.Amf3GppAccessRegistrationModification, ueID string) (
	problemDetails *models.ProblemDetails,
) {
	var patchItemReqArray []models.PatchItem
	currentContext := udmContext.UDM_Self().GetAmf3gppRegContext(ueID)
	if currentContext == nil {
		logger.UecmLog.Errorln("[UpdateAmf3gppAccess] Empty Amf3gppRegContext")
		return utils.ProblemDetailsWithCause("Context not found", http.StatusForbidden, "", utils.CauseContextNotFound)
	}

	// TS 29.503 Table 6.2.6.2.7-1: guami identifies the requesting AMF and is only used to validate the
	// request; it does not imply a deregistration (purgeFlag does) and is not modified.
	if guami, ok := request.GetGuamiOk(); ok {
		udmUe, _ := udmContext.UDM_Self().UdmUeFindBySupi(ueID)
		if !udmUe.SameAsStoredGUAMI3gpp(*guami) {
			logger.UecmLog.Errorln(utils.CauseInvalidGuami)
			return utils.ProblemDetailsWithCause("Invalid GUAMI", http.StatusForbidden, "", utils.CauseInvalidGuami)
		}
	}

	purgeFlag := request.GetPurgeFlag()
	if purgeFlag {
		patchItemTmp := models.NewPatchItem(models.PATCHOPERATION_REPLACE, "/PurgeFlag")
		patchItemTmp.SetValue(purgeFlag)
		patchItemReqArray = append(patchItemReqArray, *patchItemTmp)
	}

	pei := request.GetPei()
	if pei != "" {
		patchItemTmp := models.NewPatchItem(models.PATCHOPERATION_REPLACE, "/Pei")
		patchItemTmp.SetValue(pei)
		patchItemReqArray = append(patchItemReqArray, *patchItemTmp)
	}

	imsVoPs := request.GetImsVoPs()
	if imsVoPs != "" {
		patchItemTmp := models.NewPatchItem(models.PATCHOPERATION_REPLACE, "/ImsVoPs")
		patchItemTmp.SetValue(imsVoPs)
		patchItemReqArray = append(patchItemReqArray, *patchItemTmp)
	}

	backupAmfInfo := request.GetBackupAmfInfo()
	if backupAmfInfo != nil {
		patchItemTmp := models.NewPatchItem(models.PATCHOPERATION_REPLACE, "/BackupAmfInfo")
		patchItemTmp.SetValue(backupAmfInfo)
		patchItemReqArray = append(patchItemReqArray, *patchItemTmp)
	}

	if len(patchItemReqArray) == 0 {
		// Nothing to modify (e.g. only the guami validator was present).
		return nil
	}

	clientAPI, err := createUDMClientToUDR(ueID)
	if err != nil {
		return utils.ProblemDetailsSystemFailure(err.Error())
	}

	apiAmfContext3gppRequest := clientAPI.AMF3GPPAccessRegistrationDocumentAPI.AmfContext3gpp(context.Background(), ueID)
	apiAmfContext3gppRequest = apiAmfContext3gppRequest.PatchItem(patchItemReqArray)
	_, resp, err := clientAPI.AMF3GPPAccessRegistrationDocumentAPI.AmfContext3gppExecute(apiAmfContext3gppRequest)
	if err != nil {
		return problemDetailsFromClientError(logger.UecmLog, resp, err)
	}
	defer func() {
		if rspCloseErr := resp.Body.Close(); rspCloseErr != nil {
			logger.UecmLog.Errorf("AmfContext3gpp response body cannot close: %+v", rspCloseErr)
		}
	}()

	return nil
}

// HandleUpdateAmfNon3gppAccessRequest TODO: ueID may be SUPI or GPSI, but this function did not handle this condition
func HandleUpdateAmfNon3gppAccessRequest(request *httpwrapper.Request) *httpwrapper.Response {
	logger.UecmLog.Debugln("handle UpdateAmfNon3gppAccessRequest")
	requestMSG := request.Body.(models.AmfNon3GppAccessRegistrationModification)
	ueID := request.Params["ueId"]
	problemDetails := UpdateAmfNon3gppAccessProcedure(requestMSG, ueID)
	if problemDetails != nil {
		stats.IncrementUdmUeContextManagementStats("update", uecmAmfNon3gppAccess, "FAILURE")
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	stats.IncrementUdmUeContextManagementStats("update", uecmAmfNon3gppAccess, "SUCCESS")
	return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
}

func UpdateAmfNon3gppAccessProcedure(request models.AmfNon3GppAccessRegistrationModification, ueID string) (
	problemDetails *models.ProblemDetails,
) {
	var patchItemReqArray []models.PatchItem
	currentContext := udmContext.UDM_Self().GetAmfNon3gppRegContext(ueID)
	if currentContext == nil {
		logger.UecmLog.Errorln("[UpdateAmfNon3gppAccess] Empty AmfNon3gppRegContext")
		return utils.ProblemDetailsContextNotFound("")
	}

	// See UpdateAmf3gppAccessProcedure: guami is only a request validator.
	if guami, ok := request.GetGuamiOk(); ok {
		udmUe, _ := udmContext.UDM_Self().UdmUeFindBySupi(ueID)
		if !udmUe.SameAsStoredGUAMINon3gpp(*guami) {
			logger.UecmLog.Errorln(utils.CauseInvalidGuami)
			return utils.ProblemDetailsWithCause("Invalid GUAMI", http.StatusForbidden, "", utils.CauseInvalidGuami)
		}
	}

	purgeFlag := request.GetPurgeFlag()
	if purgeFlag {
		patchItemTmp := models.NewPatchItem(models.PATCHOPERATION_REPLACE, "/PurgeFlag")
		patchItemTmp.SetValue(purgeFlag)
		patchItemReqArray = append(patchItemReqArray, *patchItemTmp)
	}

	pei := request.GetPei()
	if pei != "" {
		patchItemTmp := models.NewPatchItem(models.PATCHOPERATION_REPLACE, "/Pei")
		patchItemTmp.SetValue(pei)
		patchItemReqArray = append(patchItemReqArray, *patchItemTmp)
	}

	imsVoPs := request.GetImsVoPs()
	if imsVoPs != "" {
		patchItemTmp := models.NewPatchItem(models.PATCHOPERATION_REPLACE, "/ImsVoPs")
		patchItemTmp.SetValue(imsVoPs)
		patchItemReqArray = append(patchItemReqArray, *patchItemTmp)
	}

	backupAmfInfo := request.GetBackupAmfInfo()
	if backupAmfInfo != nil {
		patchItemTmp := models.NewPatchItem(models.PATCHOPERATION_REPLACE, "/BackupAmfInfo")
		patchItemTmp.SetValue(backupAmfInfo)
		patchItemReqArray = append(patchItemReqArray, *patchItemTmp)
	}

	if len(patchItemReqArray) == 0 {
		// Nothing to modify (e.g. only the guami validator was present).
		return nil
	}

	clientAPI, err := createUDMClientToUDR(ueID)
	if err != nil {
		return utils.ProblemDetailsSystemFailure(err.Error())
	}

	apiAmfContextNon3gppRequest := clientAPI.AMFNon3GPPAccessRegistrationDocumentAPI.AmfContextNon3gpp(context.Background(), ueID)
	apiAmfContextNon3gppRequest = apiAmfContextNon3gppRequest.PatchItem(patchItemReqArray)
	_, resp, err := clientAPI.AMFNon3GPPAccessRegistrationDocumentAPI.AmfContextNon3gppExecute(apiAmfContextNon3gppRequest)
	if err != nil {
		return problemDetailsFromClientError(logger.UecmLog, resp, err)
	}
	defer func() {
		if rspCloseErr := resp.Body.Close(); rspCloseErr != nil {
			logger.UecmLog.Errorf("AmfContextNon3gpp response body cannot close: %+v", rspCloseErr)
		}
	}()

	return nil
}

func HandleDeregistrationSmfRegistrations(request *httpwrapper.Request) *httpwrapper.Response {
	logger.UecmLog.Debugln("handle DeregistrationSmfRegistrations")
	ueID := request.Params["ueId"]
	pduSessionIDStr := request.Params["pduSessionId"]

	pduSessionID, err := strconv.ParseInt(pduSessionIDStr, 10, 32)
	if err != nil {
		logger.UecmLog.Errorln("pduSessionID error:", err)
		problemDetails := utils.ProblemDetailsMalformedRequestSyntax(err.Error())
		stats.IncrementUdmUeContextManagementStats("delete", uecmSmfRegistrations, "FAILURE")
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}

	problemDetails := DeregistrationSmfRegistrationsProcedure(ueID, int32(pduSessionID))
	if problemDetails != nil {
		stats.IncrementUdmUeContextManagementStats("delete", uecmSmfRegistrations, "FAILURE")
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	stats.IncrementUdmUeContextManagementStats("delete", uecmSmfRegistrations, "SUCCESS")
	return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
}

func DeregistrationSmfRegistrationsProcedure(ueID string, pduSessionID int32) (problemDetails *models.ProblemDetails) {
	clientAPI, err := createUDMClientToUDR(ueID)
	if err != nil {
		return utils.ProblemDetailsSystemFailure(err.Error())
	}

	apiDeleteSmfRegistrationRequest := clientAPI.SMFRegistrationDocumentAPI.DeleteSmfRegistration(context.Background(), ueID, pduSessionID)
	resp, err := clientAPI.SMFRegistrationDocumentAPI.DeleteSmfRegistrationExecute(apiDeleteSmfRegistrationRequest)
	if err != nil {
		return problemDetailsFromClientError(logger.UecmLog, resp, err)
	}
	defer func() {
		if rspCloseErr := resp.Body.Close(); rspCloseErr != nil {
			logger.UecmLog.Errorf("DeleteSmfRegistration response body cannot close: %+v", rspCloseErr)
		}
	}()

	return nil
}

// HandleRegistrationSmfRegistrationsRequest SmfRegistrations
func HandleRegistrationSmfRegistrationsRequest(request *httpwrapper.Request) *httpwrapper.Response {
	logger.UecmLog.Debugln("handle RegistrationSmfRegistrations")
	registerRequest := request.Body.(models.SmfRegistration)
	ueID := request.Params["ueId"]
	pduSessionID := request.Params["pduSessionId"]
	header, response, problemDetails := RegistrationSmfRegistrationsProcedure(&registerRequest, ueID, pduSessionID)
	if response != nil {
		stats.IncrementUdmUeContextManagementStats("create", uecmSmfRegistrations, "SUCCESS")
		// status code is based on SPEC, and option headers
		return httpwrapper.NewResponse(http.StatusCreated, header, response)
	}
	if problemDetails != nil {
		stats.IncrementUdmUeContextManagementStats("create", uecmSmfRegistrations, "FAILURE")
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	stats.IncrementUdmUeContextManagementStats("create", uecmSmfRegistrations, "SUCCESS")
	// all nil
	return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
}

// RegistrationSmfRegistrationsProcedure SmfRegistrationsProcedure
func RegistrationSmfRegistrationsProcedure(request *models.SmfRegistration, ueID string, pduSessionID string) (
	header http.Header, response *models.SmfRegistration, problemDetails *models.ProblemDetails,
) {
	// Validate before mutating context to avoid persisting invalid state.
	pduID64, err := strconv.ParseInt(pduSessionID, 10, 32)
	if err != nil {
		return nil, nil, utils.ProblemDetailsMalformedRequestSyntax(err.Error())
	}
	pduID32 := int32(pduID64)

	// Check existence before CreateSmfRegContext; that call always sets PduSessionID.
	contextExisted := !udmContext.UDM_Self().UdmSmfRegContextNotExists(ueID)
	udmContext.UDM_Self().CreateSmfRegContext(ueID, pduSessionID)

	clientAPI, err := createUDMClientToUDR(ueID)
	if err != nil {
		return nil, nil, utils.ProblemDetailsSystemFailure(err.Error())
	}

	apiCreateOrUpdateSmfRegistrationRequest := clientAPI.SMFRegistrationDocumentAPI.CreateOrUpdateSmfRegistration(context.Background(), ueID,
		pduID32)
	apiCreateOrUpdateSmfRegistrationRequest = apiCreateOrUpdateSmfRegistrationRequest.SmfRegistration(*request)
	_, resp, err := clientAPI.SMFRegistrationDocumentAPI.CreateOrUpdateSmfRegistrationExecute(apiCreateOrUpdateSmfRegistrationRequest)
	if err != nil {
		return nil, nil, problemDetailsFromClientError(logger.UecmLog, resp, err)
	}
	defer func() {
		if rspCloseErr := resp.Body.Close(); rspCloseErr != nil {
			logger.UecmLog.Errorf("CreateOrUpdateSmfRegistration response body cannot close: %+v", rspCloseErr)
		}
	}()

	if contextExisted {
		return nil, nil, nil
	}
	header = make(http.Header)
	udmUe, _ := udmContext.UDM_Self().UdmUeFindBySupi(ueID)
	header.Set("Location", udmUe.GetLocationURI(udmContext.LocationUriSmfRegistration))
	return header, request, nil
}
