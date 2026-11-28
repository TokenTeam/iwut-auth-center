package domain

import "time"

type Source int32

const (
	AdminRoster Source = iota + 1
	Search
)

type Request struct {
	Source    Source
	Query     *string
	PageSize  int32
	PageToken string
}

type Counts struct {
	Granted, Effective uint32
}

type Item struct {
	AuthID, DeveloperHandle, AccountStatus, DeveloperStatus      string
	Match                                                        int32
	PlatformAdministratorGranted, PlatformAdministratorEffective bool
	ApplicationReview, ApplicationOperations, Script             Counts
}

type Page struct {
	Items         []Item
	NextPageToken string
	ObservedAt    time.Time
}
