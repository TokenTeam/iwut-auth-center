package usecase

import (
	admin "iwut-auth-center/internal/administrator/domain"
	appops "iwut-auth-center/internal/applicationoperations/domain"
	directory "iwut-auth-center/internal/manageduserdirectory/domain"
	d "iwut-auth-center/internal/personnelgovernance/domain"
	reviewer "iwut-auth-center/internal/reviewer/domain"
	script "iwut-auth-center/internal/scriptpermission/domain"
)

func Summarize(identity directory.Item, principal admin.Snapshot) (d.Item, error) {
	state, err := principal.State()
	if err != nil || state.AuthID != identity.AuthID || state.AccountStatus != identity.AccountStatus {
		return d.Item{}, admin.ErrUnavailable
	}
	item := d.Item{
		AuthID: identity.AuthID, DeveloperHandle: identity.DeveloperHandle, AccountStatus: identity.AccountStatus,
		DeveloperStatus: identity.DeveloperStatus, Match: int32(identity.Match),
		PlatformAdministratorGranted: state.Granted, PlatformAdministratorEffective: state.Effective(),
	}
	for _, permission := range principal.Permissions {
		switch {
		case permission == reviewer.ProfileReviewer || permission == reviewer.Reviewer:
			item.ApplicationReview.Granted++
		case appops.ValidPermission(permission):
			item.ApplicationOperations.Granted++
		case script.KnownPermission(permission):
			item.Script.Granted++
		}
	}
	if state.AccountStatus == "ACTIVE" {
		item.ApplicationReview.Effective = item.ApplicationReview.Granted
		item.ApplicationOperations.Effective = item.ApplicationOperations.Granted
		item.Script.Effective = item.Script.Granted
	}
	return item, nil
}
