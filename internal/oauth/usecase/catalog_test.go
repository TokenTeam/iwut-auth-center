package usecase

import d "iwut-auth-center/internal/oauth/domain"

func selectedTestCatalog(c d.Catalog, names []string) d.Catalog {
	scopes := []d.Scope{}
	for _, scope := range c.Scopes {
		if d.Contains(names, scope.Name) {
			scopes = append(scopes, scope)
		}
	}
	c.Scopes = scopes
	return c
}
func (tx *userInfoTimeTx) CatalogForScopes(names []string) (d.Catalog, error) {
	c, err := tx.Catalog()
	return selectedTestCatalog(c, names), err
}
func (tx *campusInfoTx) CatalogForScopes(names []string) (d.Catalog, error) {
	c, err := tx.Catalog()
	return selectedTestCatalog(c, names), err
}
func (tx *storageTestTx) CatalogForScopes(names []string) (d.Catalog, error) {
	c, err := tx.Catalog()
	return selectedTestCatalog(c, names), err
}
func (tx *consentStore) CatalogForScopes(names []string) (d.Catalog, error) {
	c, err := tx.Catalog()
	return selectedTestCatalog(c, names), err
}
