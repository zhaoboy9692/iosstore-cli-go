module iosstore/store

go 1.25

require (
	iosstore/adi v0.0.0
	iosstore/core v0.0.0
	iosstore/sap v0.0.0
)

replace (
	iosstore/adi => ../adi
	iosstore/core => ../core
	iosstore/sap => ../sap
)
