module iosstore/engine

go 1.25

require (
	iosstore/adi v0.0.0
	iosstore/core v0.0.0
	iosstore/fairplay v0.0.0
	iosstore/sap v0.0.0
	iosstore/store v0.0.0
)

replace (
	iosstore/adi => ../adi
	iosstore/core => ../core
	iosstore/fairplay => ../fairplay
	iosstore/sap => ../sap
	iosstore/store => ../store
)
