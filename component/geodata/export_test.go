package geodata

// ResetInit makes the next Init calls check the databases again, as at start.
func ResetInit() {
	initGeoSite, initGeoIP, initASN = false, 0, false
	geoSiteChecked, geoIPChecked, asnChecked = "", "", ""
	ClearGeoSiteCache()
	ClearGeoIPCache()
}
